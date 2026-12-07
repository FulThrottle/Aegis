namespace Aegis.Application.Abstractions.Authentication;

public sealed record DeviceAccessIdentity(string AccountId, string AccessToken);
public sealed record DeviceAccessState(string State, string Hostname, string? AccountId = null,
    string Protection = "Windows Hello; TPM не перевірено");
public sealed record DeviceAccessPublicKey(string PublicKey, string KeyId);
public interface IDeviceAccessKey
{
    string Hostname { get; }
    Task<DeviceAccessPublicKey?> ReadAsync(string accountId);
    Task<DeviceAccessPublicKey?> CreateAsync(string accountId);
    Task<string?> SignAsync(string accountId, string payload);
}
public interface IDeviceAccessService
{
    void SetIdentity(DeviceAccessIdentity? identity);
    Task<DeviceAccessState> UpdateAsync(bool createKey = false, bool connect = true, CancellationToken ct = default);
    void Disconnect();
}
