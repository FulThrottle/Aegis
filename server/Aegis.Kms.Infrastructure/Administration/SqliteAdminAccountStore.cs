using System.Data.Common;
using System.Data;
using Aegis.Kms.Application.Administration;
using Aegis.Kms.Application.Policies;
using Aegis.Kms.Infrastructure.Persistence;
using Microsoft.Data.Sqlite;

namespace Aegis.Kms.Infrastructure.Administration;

public sealed class SqliteAdminAccountStore(SqliteKmsOptions options, IServerClock clock, IMonotonicSecurityRevisionStore revisionStore) : IAdminAccountStore
{
    public Task<AdminResult> CreateSuspendedAsync(string id, string actor, CancellationToken cancellationToken = default) => MutateAsync(async (c,t) =>
    {
        using var insert = c.CreateCommand(); insert.Transaction = t;
        insert.CommandText = "INSERT INTO accounts(account_id,matrix_user_id,state,version) VALUES(@id,@id,'Suspended',0) ON CONFLICT DO NOTHING;";
        insert.Parameters.AddWithValue("@id", id);
        if (await insert.ExecuteNonQueryAsync(cancellationToken) != 1) return new(false, "user_exists");
        await SyncAsync(c,t,id,"CreatePending",cancellationToken);
        await AuditAsync(c,t,actor,id,"create_reserved","Suspended",cancellationToken);
        return new(true, "reserved");
    }, cancellationToken);

    public Task<AdminResult> SetStateAsync(string id, bool blocked, string actor, CancellationToken cancellationToken = default) => MutateAsync(async (c,t) =>
    {
        using var update = c.CreateCommand(); update.Transaction = t;
        update.CommandText = "UPDATE accounts SET state=@state,version=version+1 WHERE account_id=@id AND state <> 'Revoked';";
        update.Parameters.AddWithValue("@id", id); update.Parameters.AddWithValue("@state", blocked ? "Suspended" : "Active");
        if (await update.ExecuteNonQueryAsync(cancellationToken) != 1) return new(false, "kms_account_missing_or_revoked");
        if (blocked) await RevokeAsync(c,t,id,cancellationToken);
        await SyncAsync(c,t,id,blocked ? "BlockPending" : "Aligned",cancellationToken);
        await AuditAsync(c,t,actor,id,blocked ? "kms_block" : "kms_unblock","Succeeded",cancellationToken);
        return new(true, "state_changed");
    }, cancellationToken);

    public Task<AdminResult> RevokeSessionsAsync(string id, string actor, CancellationToken cancellationToken = default) => MutateAsync(async (c,t) =>
    {
        using var exists = c.CreateCommand(); exists.Transaction=t;
        exists.CommandText="SELECT COUNT(*) FROM accounts WHERE account_id=@id;"; exists.Parameters.AddWithValue("@id",id);
        if (Convert.ToInt64(await exists.ExecuteScalarAsync(cancellationToken)) == 0) return new(false,"kms_account_missing");
        await RevokeAsync(c,t,id,cancellationToken);
        await AuditAsync(c,t,actor,id,"kms_sessions_revoked","Succeeded",cancellationToken);
        return new(true,"sessions_revoked");
    },cancellationToken);

    public async Task SetSyncStateAsync(string id, string state, string actor, string action, CancellationToken cancellationToken = default)
    {
        var result = await MutateAsync(async (c,t) =>
        {
            using var reserve=c.CreateCommand();reserve.Transaction=t;
            reserve.CommandText="INSERT INTO accounts(account_id,matrix_user_id,state,version) VALUES(@id,@id,'Suspended',0) ON CONFLICT DO NOTHING;";
            reserve.Parameters.AddWithValue("@id",id);await reserve.ExecuteNonQueryAsync(cancellationToken);
            await SyncAsync(c,t,id,state,cancellationToken); await AuditAsync(c,t,actor,id,action,state,cancellationToken);
            return new(true,"recorded");
        }, cancellationToken);
        if (!result.Succeeded) throw new IOException("Administrative state could not be recorded.");
    }

    public async Task RecordEventAsync(string actor, string target, string action, string result, CancellationToken cancellationToken = default)
    {
        await using var c = await OpenAsync(cancellationToken);
        await AuditAsync(c,null,actor,target,action,result,cancellationToken);
    }

    public async Task<IReadOnlyList<AdminAccountSummary>> ReadAccountsAsync(CancellationToken cancellationToken = default)
    {
        await using var c = await OpenAsync(cancellationToken); using var query=c.CreateCommand();
        query.CommandText = """
            SELECT a.account_id,a.state,x.last_seen_at,
                (SELECT COUNT(*) FROM sessions s WHERE s.account_id=a.account_id AND s.state='Active' AND s.expires_at > @now),
                (SELECT COUNT(*) FROM documents d WHERE d.sender_account_id=a.account_id),
                (SELECT COUNT(*) FROM release_sessions r WHERE r.account_id=a.account_id),
                CASE WHEN EXISTS(SELECT 1 FROM recipient_public_keys k WHERE k.account_id=a.account_id) THEN 1 ELSE 0 END,COALESCE(m.sync_state,'Aligned')
            FROM accounts a LEFT JOIN account_activity x ON x.account_id=a.account_id
            LEFT JOIN admin_sync_state m ON m.account_id=a.account_id ORDER BY a.account_id LIMIT 1000;
            """;
        query.Parameters.AddWithValue("@now",clock.UtcNow.ToString("O"));
        var rows = new List<AdminAccountSummary>(); using var reader=await query.ExecuteReaderAsync(cancellationToken);
        while(await reader.ReadAsync(cancellationToken)) rows.Add(new(reader.GetString(0),reader.GetString(1),
            reader.IsDBNull(2)?null:DateTimeOffset.Parse(reader.GetString(2)),Convert.ToInt32(reader.GetValue(3)),Convert.ToInt32(reader.GetValue(4)),Convert.ToInt32(reader.GetValue(5)),Convert.ToInt32(reader.GetValue(6))!=0,reader.GetString(7)));
        return rows;
    }
    public async Task<IReadOnlyList<AdminEvent>> ReadEventsAsync(string? accountId=null, CancellationToken cancellationToken = default)
    {
        await using var c=await OpenAsync(cancellationToken);using var q=c.CreateCommand();
        q.CommandText="SELECT id,actor_id,target_id,action,result_code,occurred_at FROM admin_events WHERE @id IS NULL OR target_id=@id ORDER BY id DESC LIMIT 100;";
        q.Parameters.AddWithValue("@id", (object?)accountId ?? DBNull.Value);
        var rows=new List<AdminEvent>();using var r=await q.ExecuteReaderAsync(cancellationToken);
        while(await r.ReadAsync(cancellationToken)) rows.Add(new(r.GetInt64(0),r.GetString(1),r.GetString(2),r.GetString(3),r.GetString(4),DateTimeOffset.Parse(r.GetString(5))));
        return rows;
    }
    public async Task<IReadOnlyList<UserActivityEvent>> ReadActivityAsync(string accountId, CancellationToken cancellationToken = default)
    {
        await using var c=await OpenAsync(cancellationToken);using var q=c.CreateCommand();
        q.CommandText="SELECT category,result_code,document_id,occurred_at FROM audit_events WHERE actor_id=@id ORDER BY audit_id DESC LIMIT 100;";
        q.Parameters.AddWithValue("@id",accountId);
        var rows=new List<UserActivityEvent>();using var r=await q.ExecuteReaderAsync(cancellationToken);
        while(await r.ReadAsync(cancellationToken)) rows.Add(new(r.GetString(0),r.GetString(1),r.IsDBNull(2)?null:r.GetString(2),DateTimeOffset.Parse(r.GetString(3))));
        return rows;
    }

    private async Task<AdminResult> MutateAsync(Func<DbConnection,DbTransaction,Task<AdminResult>> action, CancellationToken token)
    {
        try
        {
            await using var c=await OpenAsync(token);using var t=await c.BeginSecurityTransactionAsync();
            using var q=c.CreateCommand();q.Transaction=t;q.CommandText="SELECT revision FROM security_revision WHERE singleton_id=1;";
            var revision=Convert.ToInt64(await q.ExecuteScalarAsync(token));
            var external=await revisionStore.ReadAsync(token);
            if(external is null && revision==0) { await revisionStore.WriteAsync(0,token); external=0; }
            if(external!=revision) return new(false,"security_revision_mismatch");
            var result=await action(c,t);
            if(!result.Succeeded) return result;
            q.CommandText="UPDATE security_revision SET revision=revision+1 WHERE singleton_id=1 AND revision=@revision;";q.Parameters.AddWithValue("@revision",revision);
            if(await q.ExecuteNonQueryAsync(token)!=1) return new(false,"revision_conflict");
            await revisionStore.WriteAsync(checked(revision+1),token);t.Commit();return result;
        }
        catch(Exception e) when(e is DbException or IOException or UnauthorizedAccessException) { return new(false,"kms_temporarily_unavailable"); }
    }
    private static async Task RevokeAsync(DbConnection c, DbTransaction t, string id, CancellationToken token)
    {
        using var q=c.CreateCommand();q.Transaction=t;
        q.CommandText="""
            UPDATE sessions SET state='Revoked',version=version+1 WHERE account_id=@id AND state='Active';
            UPDATE activation_codes SET state='Revoked' WHERE account_id=@id AND state='Issued';
            UPDATE release_sessions SET state='Revoked' WHERE account_id=@id AND state='Authorized';
            """;q.Parameters.AddWithValue("@id",id);await q.ExecuteNonQueryAsync(token);
    }
    private static async Task SyncAsync(DbConnection c, DbTransaction t, string id, string state, CancellationToken token)
    {
        using var q=c.CreateCommand();q.Transaction=t;
        q.CommandText="INSERT INTO admin_sync_state(account_id,sync_state) VALUES(@id,@state) ON CONFLICT(account_id) DO UPDATE SET sync_state=@state;";
        q.Parameters.AddWithValue("@id",id);q.Parameters.AddWithValue("@state",state);await q.ExecuteNonQueryAsync(token);
    }
    private async Task AuditAsync(DbConnection c, DbTransaction? t, string actor, string target, string action, string result, CancellationToken token)
    {
        using var q=c.CreateCommand();q.Transaction=t;
        q.CommandText="INSERT INTO admin_events(actor_id,target_id,action,result_code,occurred_at) VALUES(@actor,@target,@action,@result,@at);";
        q.Parameters.AddWithValue("@actor",actor);q.Parameters.AddWithValue("@target",target);q.Parameters.AddWithValue("@action",action);
        q.Parameters.AddWithValue("@result",result);q.Parameters.AddWithValue("@at",clock.UtcNow.ToString("O"));await q.ExecuteNonQueryAsync(token);
    }
    private async Task<DbConnection> OpenAsync(CancellationToken token)
    { var c=options.CreateConnection();await c.OpenAsync(token);return c; }
}
