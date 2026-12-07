namespace Aegis.Kms.Application.Sessions;
public sealed record DeviceAccessChallenge(string ChallengeId, string Payload, string AccountId, string KeyId, DateTimeOffset ExpiresAt);
public sealed record DeviceAccessSummary(string AccountId, string KeyId, string Hostname, string State, DateTimeOffset CreatedAt,
    string Protection = "Windows Hello; TPM not verified");
public sealed record DeviceAccessCompletion(string State, SessionCredentials? Credentials = null);
public interface IDeviceAccessStore
{
    Task<DeviceAccessChallenge?> BeginAsync(string verifiedAccount, string publicKey, string hostname, string purpose, CancellationToken ct = default);
    Task<DeviceAccessCompletion> CompleteAsync(string challengeId, string signature, CancellationToken ct = default);
    Task<DeviceAccessSummary?> ReadAsync(string verifiedAccount, string keyId, CancellationToken ct = default);
    Task<IReadOnlyList<DeviceAccessSummary>> ListAsync(CancellationToken ct = default);
    Task<bool> DecideAsync(string keyId, string action, string administrator, CancellationToken ct = default);
}
