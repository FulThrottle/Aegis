namespace Aegis.Kms.Application.Administration;

public sealed record AdminAccountSummary(string AccountId, string State, DateTimeOffset? LastSeenAt,
    int ActiveSessions, int DocumentsSent, int Releases, bool KeyEnrolled, string SyncState);
public sealed record AdminEvent(long Id, string Actor, string Target, string Action, string Result, DateTimeOffset At);
public sealed record UserActivityEvent(string Category, string Result, string? DocumentId, DateTimeOffset At);
public sealed record MatrixAdminUser(string UserId, string? DisplayName, bool IsAdmin, bool Locked, bool Suspended,
    bool Deactivated, DateTimeOffset? LastSeenAt);
public sealed record MatrixUserPage(IReadOnlyList<MatrixAdminUser> Users, string? NextToken, int Total);
public sealed record MatrixUserDevice(string Id, string? Name, DateTimeOffset? LastSeenAt);
public sealed record AdminResult(bool Succeeded, string Code);

public interface IAdminAccountStore
{
    Task<AdminResult> CreateSuspendedAsync(string accountId, string actor, CancellationToken cancellationToken = default);
    Task<AdminResult> SetStateAsync(string accountId, bool blocked, string actor, CancellationToken cancellationToken = default);
    Task<AdminResult> RevokeSessionsAsync(string accountId, string actor, CancellationToken cancellationToken = default);
    Task SetSyncStateAsync(string accountId, string state, string actor, string action, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<AdminAccountSummary>> ReadAccountsAsync(CancellationToken cancellationToken = default);
    Task<IReadOnlyList<AdminEvent>> ReadEventsAsync(string? accountId = null, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<UserActivityEvent>> ReadActivityAsync(string accountId, CancellationToken cancellationToken = default);
    Task RecordEventAsync(string actor, string target, string action, string result, CancellationToken cancellationToken = default);
}

public interface IMatrixAdminGateway
{
    Task<MatrixUserPage> ListAsync(string? search, string? from, CancellationToken cancellationToken = default);
    Task<MatrixAdminUser?> FindAsync(string userId, CancellationToken cancellationToken = default);
    Task<AdminResult> CreateAsync(string userId, string password, string displayName, CancellationToken cancellationToken = default);
    Task<AdminResult> SetBlockedAsync(string userId, bool blocked, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<MatrixUserDevice>> ReadDevicesAsync(string userId, CancellationToken cancellationToken = default);
    Task<AdminResult> LogoutDevicesAsync(string userId, CancellationToken cancellationToken = default);
    Task<AdminResult> ResetPasswordAsync(string userId, string password, CancellationToken cancellationToken = default);
}
