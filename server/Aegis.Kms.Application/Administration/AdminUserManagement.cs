using Aegis.Kms.Application.Sessions;

namespace Aegis.Kms.Application.Administration;

public sealed class AdminUserManagement(IMatrixAdminGateway matrix, IAdminAccountStore accounts, IAccountSessionService sessions, string serverName)
{
    public string? UserId(string localpart) => localpart.Length is > 0 and <= 64 &&
        localpart.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-' or '.')
        ? $"@{localpart}:{serverName}" : null;
    private bool IsLocal(string userId) => userId.StartsWith('@') && userId.EndsWith(":" + serverName, StringComparison.Ordinal) &&
        UserId(userId[1..^(serverName.Length + 1)]) == userId;
    private async Task<bool> CanManageAsync(string userId, CancellationToken cancellationToken) =>
        IsLocal(userId) && await matrix.FindAsync(userId, cancellationToken) is { IsAdmin: false, Deactivated: false };

    private readonly SemaphoreSlim _createGate = new(1,1);
    public async Task<AdminResult> CreateAsync(string localpart, string displayName, string password, string actor, CancellationToken cancellationToken = default)
    {
        await _createGate.WaitAsync(cancellationToken);
        try { return await CreateInternalAsync(localpart,displayName,password,actor,cancellationToken); }
        finally { _createGate.Release(); }
    }
    public async Task<AdminResult> LinkExistingAsync(string id,string actor,CancellationToken cancellationToken=default)
    {
        if(!IsLocal(id) || await matrix.FindAsync(id,cancellationToken) is not {IsAdmin:false,Deactivated:false,Locked:false,Suspended:false})
            return new(false,"protected_or_missing_user");
        var reserved=await accounts.CreateSuspendedAsync(id,actor,cancellationToken);
        if(!reserved.Succeeded)return reserved;
        var result=await accounts.SetStateAsync(id,false,actor,cancellationToken);
        await accounts.SetSyncStateAsync(id,result.Succeeded?"Aligned":"KmsEnableFailed",actor,"link_existing",cancellationToken);
        return result.Succeeded?new(true,"linked_existing"):result;
    }
    private async Task<AdminResult> CreateInternalAsync(string localpart, string displayName, string password, string actor, CancellationToken cancellationToken = default)
    {
        var id = UserId(localpart);
        if (id is null || displayName.Length > 128 || password.Length is < 12 or > 256) return new(false, "invalid_input");
        if (await matrix.FindAsync(id, cancellationToken) is not null) return new(false, "user_exists");
        var reserved = await accounts.CreateSuspendedAsync(id, actor, cancellationToken);
        if (!reserved.Succeeded)
        {
            var previous=(await accounts.ReadAccountsAsync(cancellationToken)).FirstOrDefault(a=>a.AccountId==id);
            if(previous is not {State:"Suspended",SyncState:"CreateFailed" or "CreatePending"})return reserved;
            await accounts.SetSyncStateAsync(id,"CreatePending",actor,"retry_create",cancellationToken);
        }
        var result = await matrix.CreateAsync(id, password, displayName, cancellationToken);
        if (!result.Succeeded)
        {
            await accounts.SetSyncStateAsync(id, "CreateFailed", actor, "create", cancellationToken);
            return new(false, "matrix_create_failed_kms_suspended");
        }
        var enabled = await accounts.SetStateAsync(id, false, actor, cancellationToken);
        await accounts.SetSyncStateAsync(id, enabled.Succeeded ? "Aligned" : "KmsEnableFailed", actor, "create", cancellationToken);
        return enabled.Succeeded ? new(true, "created") : new(false, "matrix_created_kms_suspended");
    }

    public async Task<AdminResult> SetBlockedAsync(string id, bool blocked, string actor, CancellationToken cancellationToken = default)
    {
        if (!await CanManageAsync(id, cancellationToken)) return new(false, "protected_or_missing_user");
        if (blocked)
        {
            var kms = await accounts.SetStateAsync(id, true, actor, cancellationToken);
            if (!kms.Succeeded && kms.Code=="kms_account_missing_or_revoked")
            {
                var reserved=await accounts.CreateSuspendedAsync(id,actor,cancellationToken);
                if(reserved.Succeeded) kms=await accounts.SetStateAsync(id,true,actor,cancellationToken);
            }
            if (!kms.Succeeded) return kms;
            var result = await matrix.SetBlockedAsync(id, true, cancellationToken);
            await accounts.SetSyncStateAsync(id, result.Succeeded ? "Aligned" : "BlockPending", actor, "block", cancellationToken);
            return result.Succeeded ? new(true, "blocked") : new(false, "kms_blocked_matrix_pending");
        }
        // Enable Matrix first. KMS stays suspended until the remote operation succeeds.
        await accounts.RecordEventAsync(actor,id,"unblock_requested","Pending",cancellationToken);
        var remote = await matrix.SetBlockedAsync(id, false, cancellationToken);
        if (!remote.Succeeded)
        {
            await accounts.SetSyncStateAsync(id, "UnblockPending", actor, "unblock", cancellationToken);
            return new(false, "matrix_unblock_failed_kms_unchanged");
        }
        var local = await accounts.SetStateAsync(id, false, actor, cancellationToken);
        if(!local.Succeeded && local.Code=="kms_account_missing_or_revoked")
        {
            var reserved=await accounts.CreateSuspendedAsync(id,actor,cancellationToken);
            if(reserved.Succeeded)local=await accounts.SetStateAsync(id,false,actor,cancellationToken);
        }
        await accounts.SetSyncStateAsync(id, local.Succeeded ? "Aligned" : "KmsEnableFailed", actor, "unblock", cancellationToken);
        return local.Succeeded ? new(true, "unblocked_new_activation_required") : new(false, "kms_enable_failed");
    }

    public async Task<AdminResult> RevokeSessionsAsync(string id, string actor, CancellationToken cancellationToken = default)
    {
        if (!await CanManageAsync(id, cancellationToken)) return new(false, "protected_or_missing_user");
        await accounts.RecordEventAsync(actor,id,"session_change_requested","Pending",cancellationToken);
        var local = await accounts.RevokeSessionsAsync(id, actor, cancellationToken);
        if (!local.Succeeded && local.Code!="kms_account_missing") return local;
        var remote = await matrix.LogoutDevicesAsync(id, cancellationToken);
        await accounts.RecordEventAsync(actor, id, "logout_devices", remote.Succeeded ? "Succeeded" : "MatrixFailed", cancellationToken);
        return remote.Succeeded ? new(true, "sessions_revoked") : new(false, "kms_revoked_matrix_pending");
    }

    public async Task<AdminResult> ResetPasswordAsync(string id, string password, string actor, CancellationToken cancellationToken = default)
    {
        if (password.Length is < 12 or > 256 || !await CanManageAsync(id, cancellationToken)) return new(false, "invalid_or_protected_user");
        await accounts.RecordEventAsync(actor,id,"session_change_requested","Pending",cancellationToken);
        var local = await accounts.RevokeSessionsAsync(id, actor, cancellationToken);
        if (!local.Succeeded && local.Code!="kms_account_missing") return local;
        var remote = await matrix.ResetPasswordAsync(id, password, cancellationToken);
        await accounts.RecordEventAsync(actor, id, "reset_password", remote.Succeeded ? "Succeeded" : "MatrixFailed", cancellationToken);
        return remote;
    }

    public async Task<IssueActivationCodeResult> IssueActivationAsync(string id, string actor, CancellationToken cancellationToken = default)
    {
        if (!await CanManageAsync(id, cancellationToken)) return new(SessionMutationStatus.AccountUnavailable);
        var user = await matrix.FindAsync(id, cancellationToken);
        if (user is null || user.Locked || user.Suspended) return new(SessionMutationStatus.AccountUnavailable);
        var result = await sessions.IssueActivationCodeAsync(new(id, actor, TimeSpan.FromHours(1)), cancellationToken);
        await accounts.RecordEventAsync(actor, id, "issue_activation", result.Status.ToString(), cancellationToken);
        return result;
    }
}
