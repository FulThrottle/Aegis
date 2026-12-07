using System.Data.Common;
using System.Data;
using System.Security.Cryptography;
using System.Text;
using Aegis.Kms.Application.Policies;
using Aegis.Kms.Application.Sessions;
using Aegis.Kms.Infrastructure.Persistence;
using Microsoft.Data.Sqlite;

namespace Aegis.Kms.Infrastructure.Sessions;
public sealed class SqliteDeviceAccessStore(SqliteKmsOptions options, IServerClock clock,
    IMonotonicSecurityRevisionStore revisionStore) : IDeviceAccessStore
{
    public async Task<DeviceAccessChallenge?> BeginAsync(string verifiedAccount, string publicKey, string hostname, string purpose, CancellationToken ct = default)
    {
        if (purpose is not ("register" or "signin") || string.IsNullOrWhiteSpace(hostname) || hostname.Length > 64 || hostname.Any(char.IsControl)) return null;
        byte[] bytes;
        try { bytes=Convert.FromBase64String(publicKey); using var rsa=RSA.Create(); rsa.ImportSubjectPublicKeyInfo(bytes,out var read);
            if(read!=bytes.Length || rsa.KeySize is < 2048 or > 4096 || bytes.Length>2048) return null; }
        catch(Exception e) when(e is FormatException or CryptographicException or ArgumentException) { return null; }
        var keyId=Convert.ToHexString(SHA256.HashData(bytes));
        return await MutateAsync<DeviceAccessChallenge?>(async(c,t,now)=>
        {
            if(!await AccountActive(c,t,verifiedAccount,ct)) return null;
            using var limit=Command(c,t,"SELECT COUNT(*) FROM device_access_challenges WHERE account_id=@a AND state='Issued' AND expires_at>@now;",("@a",verifiedAccount),("@now",Format(now)));
            if(Convert.ToInt32(await limit.ExecuteScalarAsync(ct))>=5) return null;
            using var existing=Command(c,t,"SELECT account_id FROM device_access_keys WHERE key_id=@k;",("@k",keyId));
            if(await existing.ExecuteScalarAsync(ct) is string owner && owner!=verifiedAccount) return null;
            var id=Guid.NewGuid().ToString("N"); var expiry=now.AddMinutes(2);
            var payload=Encoding.UTF8.GetBytes($"Aegis.DeviceAccess.v1\n{purpose}\n{id}\n{verifiedAccount}\n{keyId}\n{hostname}\n{Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))}\n{expiry.ToUnixTimeSeconds()}\n");
            using var insert=Command(c,t,"""
                DELETE FROM device_access_challenges WHERE expires_at < @old;
                INSERT INTO device_access_challenges(challenge_id,account_id,key_id,public_key,hostname,purpose,payload,expires_at,state)
                VALUES(@id,@a,@k,@pub,@host,@purpose,@payload,@expires,'Issued');
                """,("@old",Format(now.AddDays(-1))),("@id",id),("@a",verifiedAccount),("@k",keyId),("@pub",publicKey),("@host",hostname),("@purpose",purpose),("@payload",payload),("@expires",Format(expiry)));
            await insert.ExecuteNonQueryAsync(ct); return new(id,Convert.ToBase64String(payload),verifiedAccount,keyId,expiry);
        },null,ct);
    }
    public Task<DeviceAccessCompletion> CompleteAsync(string challengeId,string signature,CancellationToken ct=default) =>
        CompleteCoreAsync(challengeId,signature,false,ct);
    internal Task<DeviceAccessCompletion> CompleteWithWebProofAsync(string challengeId,string signature,CancellationToken ct=default) => CompleteCoreAsync(challengeId,signature,true,ct);
    private Task<DeviceAccessCompletion> CompleteCoreAsync(string challengeId,string signature,bool webProof,CancellationToken ct) =>
        MutateAsync(async(c,t,now)=>
        {
            using var select=Command(c,t,"SELECT account_id,key_id,public_key,hostname,purpose,payload,expires_at,state FROM device_access_challenges WHERE challenge_id=@id;",("@id",challengeId));
            using var reader=await select.ExecuteReaderAsync(ct);
            if(!await reader.ReadAsync(ct)) return new DeviceAccessCompletion("InvalidChallenge");
            var account=reader.GetString(0);var key=reader.GetString(1);var pub=reader.GetString(2);var host=reader.GetString(3);var purpose=reader.GetString(4);var payload=(byte[])reader[5];var expires=DateTimeOffset.Parse(reader.GetString(6));var state=reader.GetString(7);
            await reader.DisposeAsync();
            if(state!="Issued" || now>=expires || !await AccountActive(c,t,account,ct)) return new DeviceAccessCompletion("InvalidChallenge");
            using var webBinding=Command(c,t,"SELECT COUNT(*) FROM web_auth_credentials WHERE key_id=@key;",("@key",key));
            if(!webProof && Convert.ToInt64(await webBinding.ExecuteScalarAsync(ct))>0) return new DeviceAccessCompletion("WebProofRequired");
            using var consume=Command(c,t,"UPDATE device_access_challenges SET state='Used' WHERE challenge_id=@id AND state='Issued';",("@id",challengeId));
            await consume.ExecuteNonQueryAsync(ct);
            try { using var rsa=RSA.Create();rsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(pub),out _);
                if(!rsa.VerifyData(payload,Convert.FromBase64String(signature),HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1)) return new DeviceAccessCompletion("InvalidSignature"); }
            catch(Exception e) when(e is FormatException or CryptographicException or ArgumentException) { return new DeviceAccessCompletion("InvalidSignature"); }
            using var lookup=Command(c,t,"SELECT state FROM device_access_keys WHERE key_id=@k AND account_id=@a;",("@k",key),("@a",account));
            var known=await lookup.ExecuteScalarAsync(ct) as string;
            if(purpose=="register")
            {
                if(known is not null)
                {
                    if(known=="Approved") { using var rename=Command(c,t,"UPDATE device_access_keys SET hostname=@host WHERE key_id=@k;",("@host",host),("@k",key));await rename.ExecuteNonQueryAsync(ct); }
                    return new DeviceAccessCompletion(known);
                }
                using var insert=Command(c,t,"""
                    INSERT INTO device_access_keys(key_id,account_id,public_key,hostname,state,created_at) VALUES(@k,@a,@pub,@host,'Pending',@now);
                    UPDATE release_sessions SET state='Revoked' WHERE session_id IN
                      (SELECT s.session_id FROM sessions s WHERE s.account_id=@a AND NOT EXISTS(SELECT 1 FROM device_access_sessions ds WHERE ds.session_id=s.session_id)) AND state='Authorized';
                    UPDATE sessions SET state='Revoked',version=version+1 WHERE account_id=@a AND state='Active'
                      AND NOT EXISTS(SELECT 1 FROM device_access_sessions ds WHERE ds.session_id=sessions.session_id);
                    """,("@k",key),("@a",account),("@pub",pub),("@host",host),("@now",Format(now)));
                await insert.ExecuteNonQueryAsync(ct);await Audit(c,t,account,"device_requested",now,ct);return new DeviceAccessCompletion("Pending");
            }
            if(known!="Approved") return new DeviceAccessCompletion(known??"NotRegistered");
            var session=Guid.NewGuid().ToString("N");var access=Credential();var refresh=Credential();var accessExpiry=now.AddMinutes(15);var refreshExpiry=now.AddDays(30);
            using var issue=Command(c,t,"""
                UPDATE release_sessions SET state='Revoked' WHERE session_id IN(SELECT session_id FROM sessions WHERE account_id=@a AND state='Active') AND state='Authorized';
                UPDATE sessions SET state='Replaced',version=version+1 WHERE account_id=@a AND state='Active';
                INSERT INTO sessions(session_id,account_id,device_label,state,expires_at,access_token_digest,access_expires_at,refresh_token_digest,refresh_expires_at,activation_operation_id,version)
                VALUES(@s,@a,@host,'Active',@ae,@ad,@ae,@rd,@re,@op,0);
                INSERT INTO device_access_sessions(session_id,key_id) VALUES(@s,@k);
                UPDATE device_access_keys SET hostname=@host WHERE key_id=@k;
                """,("@a",account),("@s",session),("@host",host),("@ae",Format(accessExpiry)),("@ad",Digest(access)),("@rd",Digest(refresh)),("@re",Format(refreshExpiry)),("@op",challengeId),("@k",key));
            await issue.ExecuteNonQueryAsync(ct);await Audit(c,t,account,"device_session_started",now,ct);
            return new DeviceAccessCompletion("Connected",new(account,session,access,accessExpiry,refresh,refreshExpiry));
        },new DeviceAccessCompletion("Unavailable"),ct);
    public async Task<DeviceAccessSummary?> ReadAsync(string verifiedAccount,string keyId,CancellationToken ct=default)
    {
        await using var c=options.CreateConnection();await c.OpenAsync(ct);
        using var q=c.CreateCommand();q.CommandText="SELECT k.account_id,k.key_id,k.hostname,k.state,k.created_at,CASE WHEN EXISTS(SELECT 1 FROM web_auth_credentials w WHERE w.key_id=k.key_id) THEN 'WebAuthn + browser key; TPM not verified' ELSE 'Windows Hello; TPM not verified' END FROM device_access_keys k JOIN accounts a ON a.account_id=k.account_id WHERE k.key_id=@k AND k.account_id=@a AND a.state='Active';";
        q.Parameters.AddWithValue("@k",keyId);q.Parameters.AddWithValue("@a",verifiedAccount);using var rd=await q.ExecuteReaderAsync(ct);
        return await rd.ReadAsync(ct)?Summary(rd):null;
    }
    public async Task<IReadOnlyList<DeviceAccessSummary>> ListAsync(CancellationToken ct=default)
    {
        await using var c=options.CreateConnection();await c.OpenAsync(ct);using var q=c.CreateCommand();q.CommandText="SELECT account_id,key_id,hostname,state,created_at,CASE WHEN EXISTS(SELECT 1 FROM web_auth_credentials w WHERE w.key_id=device_access_keys.key_id) THEN 'WebAuthn + browser key; TPM not verified' ELSE 'Windows Hello; TPM not verified' END FROM device_access_keys ORDER BY CASE state WHEN 'Pending' THEN 0 ELSE 1 END,created_at DESC LIMIT 500;";
        var rows=new List<DeviceAccessSummary>();using var rd=await q.ExecuteReaderAsync(ct);while(await rd.ReadAsync(ct)) rows.Add(Summary(rd));return rows;
    }
    public Task<bool> DecideAsync(string keyId,string action,string administrator,CancellationToken ct=default) =>
        MutateAsync(async(c,t,now)=>
        {
            if(action is not ("approve" or "reject" or "revoke") || string.IsNullOrWhiteSpace(administrator) || administrator.Length>128) return false;
            using var read=Command(c,t,"SELECT account_id,state FROM device_access_keys WHERE key_id=@k;",("@k",keyId));using var rd=await read.ExecuteReaderAsync(ct);
            if(!await rd.ReadAsync(ct)) return false;var account=rd.GetString(0);var state=rd.GetString(1);await rd.DisposeAsync();
            if(!await AccountActive(c,t,account,ct)) return false;
            var next=action=="approve"?"Approved":action=="reject"?"Rejected":"Revoked";
            if(state==next) return true;
            if((action is "approve" or "reject") && state!="Pending") return false;
            using var update=Command(c,t,"""
                UPDATE device_access_keys SET state=@next,decided_at=@now,decided_by=@actor WHERE key_id=@k;
                """,("@next",next),("@now",Format(now)),("@actor",administrator),("@k",keyId));await update.ExecuteNonQueryAsync(ct);
            if(next is "Revoked" or "Rejected")
            {
                using var revoke=Command(c,t,"""
                    UPDATE release_sessions SET state='Revoked' WHERE session_id IN(SELECT session_id FROM device_access_sessions WHERE key_id=@k) AND state='Authorized';
                    UPDATE sessions SET state='Revoked',version=version+1 WHERE session_id IN(SELECT session_id FROM device_access_sessions WHERE key_id=@k) AND state='Active';
                    """,("@k",keyId));await revoke.ExecuteNonQueryAsync(ct);
            }
            using var audit=Command(c,t,"INSERT INTO admin_events(actor_id,target_id,action,result_code,occurred_at) VALUES(@actor,@a,@action,@state,@now);",("@actor",administrator),("@a",account),("@action","device_"+action),("@state",next),("@now",Format(now)));await audit.ExecuteNonQueryAsync(ct);return true;
        },false,ct);
    private async Task<T> MutateAsync<T>(Func<DbConnection,DbTransaction,DateTimeOffset,Task<T>> action,T unavailable,CancellationToken ct)
    {
        try
        {
            await using var c=options.CreateConnection();await c.OpenAsync(ct);using var t=await c.BeginSecurityTransactionAsync();
            using var rev=Command(c,t,"SELECT revision FROM security_revision WHERE singleton_id=1;");var current=Convert.ToInt64(await rev.ExecuteScalarAsync(ct));var external=await revisionStore.ReadAsync(ct);
            if(external is null && current==0) await revisionStore.WriteAsync(0,ct);else if(external!=current) throw new IOException("Security revision mismatch.");
            var result=await action(c,t,clock.UtcNow);var next=checked(current+1);
            using var update=Command(c,t,"UPDATE security_revision SET revision=@next WHERE singleton_id=1 AND revision=@old;",("@next",next),("@old",current));
            if(await update.ExecuteNonQueryAsync(ct)!=1) throw new IOException();await revisionStore.WriteAsync(next,ct);t.Commit();return result;
        }
        catch(Exception e) when(e is DbException or IOException or UnauthorizedAccessException) { return unavailable; }
    }
    private static DbCommand Command(DbConnection c,DbTransaction t,string sql,params (string,object)[] values)
    { var q=c.CreateCommand();q.Transaction=t;q.CommandText=sql;foreach(var (key,value) in values) q.Parameters.AddWithValue(key,value);return q; }
    private static async Task<bool> AccountActive(DbConnection c,DbTransaction t,string a,CancellationToken ct)
    {using var q=Command(c,t,"SELECT state FROM accounts WHERE account_id=@a;",("@a",a));return await q.ExecuteScalarAsync(ct) as string=="Active";}
    private static async Task Audit(DbConnection c,DbTransaction t,string a,string category,DateTimeOffset now,CancellationToken ct)
    {using var q=Command(c,t,"INSERT INTO audit_events(category,actor_id,result_code,occurred_at) VALUES(@category,@a,'Succeeded',@now);",("@category",category),("@a",a),("@now",Format(now)));await q.ExecuteNonQueryAsync(ct);}
    private static DeviceAccessSummary Summary(DbDataReader rd)=>new(rd.GetString(0),rd.GetString(1),rd.GetString(2),rd.GetString(3),DateTimeOffset.Parse(rd.GetString(4)),rd.GetString(5));
    private static string Credential()=>Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+','-').Replace('/','_');
    private static string Digest(string s)=>Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)));
    private static string Format(DateTimeOffset t)=>t.ToUniversalTime().ToString("O");
}
