namespace Aegis.Application.Abstractions.SecureFiles;

public enum KmsSessionStatus
{
    Active,
    NotConfigured,
    InvalidActivationCode,
    Expired,
    AccountUnavailable,
    TemporarilyUnavailable
}

public sealed record KmsSessionActivationResult(
    KmsSessionStatus Status,
    string? AccountId = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == KmsSessionStatus.Active;
}

public sealed record DeviceSessionCredentials(string AccountId, string SessionId, string AccessToken,
    DateTimeOffset AccessTokenExpiresAt, string RefreshCredential, DateTimeOffset RefreshCredentialExpiresAt);

public interface IKmsSessionManager : IKmsAccessTokenProvider
{
    bool IsConfigured { get; }
    bool HasActiveSession { get; }
    string? AccountId { get; }

    Task<KmsSessionActivationResult> ActivateAsync(
        string activationCode,
        string? deviceLabel = null,
        CancellationToken cancellationToken = default);

    Task<bool> AcceptDeviceSessionAsync(DeviceSessionCredentials credentials, CancellationToken ct = default) => Task.FromResult(false);
    void Clear();
}
