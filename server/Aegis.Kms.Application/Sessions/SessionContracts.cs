namespace Aegis.Kms.Application.Sessions;

public enum SessionMutationStatus
{
    Succeeded,
    InvalidRequest,
    AccountUnavailable,
    CodeInvalidOrConsumed,
    CodeExpired,
    SessionInvalidOrExpired,
    TemporarilyUnavailable
}

public sealed record IssueActivationCodeRequest(
    string AccountId,
    string IssuedBy,
    TimeSpan Lifetime);

public sealed record IssueActivationCodeResult(
    SessionMutationStatus Status,
    string? ActivationCode = null,
    DateTimeOffset? ExpiresAt = null);

public sealed record ExchangeActivationCodeRequest(
    string ActivationCode,
    string? DeviceLabel,
    Guid OperationId);

public sealed record RefreshSessionRequest(string RefreshCredential, Guid OperationId);

public sealed record SessionCredentials(
    string AccountId,
    string SessionId,
    string AccessToken,
    DateTimeOffset AccessTokenExpiresAt,
    string RefreshCredential,
    DateTimeOffset RefreshCredentialExpiresAt);

public sealed record SessionMutationResult(
    SessionMutationStatus Status,
    SessionCredentials? Credentials = null);

public sealed record AuthenticatedSession(
    string AccountId,
    string SessionId,
    string? DeviceLabel,
    DateTimeOffset ExpiresAt);

public interface IAccountSessionService
{
    Task<SessionMutationStatus> ProvisionAccountAsync(string accountId, CancellationToken cancellationToken = default);

    Task<IssueActivationCodeResult> IssueActivationCodeAsync(
        IssueActivationCodeRequest request,
        CancellationToken cancellationToken = default);

    Task<SessionMutationResult> ExchangeActivationCodeAsync(
        ExchangeActivationCodeRequest request,
        CancellationToken cancellationToken = default);

    Task<SessionMutationResult> RefreshAsync(
        RefreshSessionRequest request,
        CancellationToken cancellationToken = default);

    Task<AuthenticatedSession?> AuthenticateAsync(
        string accessToken,
        CancellationToken cancellationToken = default);
}
