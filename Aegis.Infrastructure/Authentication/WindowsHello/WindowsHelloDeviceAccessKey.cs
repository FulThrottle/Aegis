using System.Security.Cryptography;
using System.Text;
using Aegis.Application.Abstractions.Authentication;
using Windows.Security.Credentials;
using Windows.Security.Cryptography;
using Windows.Security.Cryptography.Core;

namespace Aegis.Infrastructure.Authentication.WindowsHello;

// A dedicated OS-managed signing key. It never exports private material or replaces a key.
public sealed class WindowsHelloDeviceAccessKey(IApplicationTerminationService termination) : IDeviceAccessKey
{
    public string Hostname => Environment.MachineName;
    private static string Name(string account) => "AegisSandbox.DeviceAccess." +
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(account)));
    public async Task<DeviceAccessPublicKey?> ReadAsync(string accountId)
    {
        if (!await KeyCredentialManager.IsSupportedAsync()) return null;
        var result = await KeyCredentialManager.OpenAsync(Name(accountId));
        return result.Status == KeyCredentialStatus.Success ? Public(result.Credential) : null;
    }
    public async Task<DeviceAccessPublicKey?> CreateAsync(string accountId)
    {
        try
        {
            if (!await KeyCredentialManager.IsSupportedAsync()) return Denied<DeviceAccessPublicKey>();
            var existing = await KeyCredentialManager.OpenAsync(Name(accountId));
            if (existing.Status == KeyCredentialStatus.Success) return Public(existing.Credential);
            if (existing.Status != KeyCredentialStatus.NotFound) return Denied<DeviceAccessPublicKey>();
            var result = await KeyCredentialManager.RequestCreateAsync(Name(accountId), KeyCredentialCreationOption.FailIfExists);
            return result.Status == KeyCredentialStatus.Success ? Public(result.Credential) : Denied<DeviceAccessPublicKey>();
        }
        catch (Exception) { return Denied<DeviceAccessPublicKey>(); }
    }
    public async Task<string?> SignAsync(string accountId, string payload)
    {
        try
        {
            var opened = await KeyCredentialManager.OpenAsync(Name(accountId));
            if (opened.Status != KeyCredentialStatus.Success) return Denied<string>();
            var result = await opened.Credential.RequestSignAsync(CryptographicBuffer.DecodeFromBase64String(payload));
            return result.Status == KeyCredentialStatus.Success ? CryptographicBuffer.EncodeToBase64String(result.Result) : Denied<string>();
        }
        catch (Exception) { return Denied<string>(); }
    }
    private T? Denied<T>() where T : class { termination.Terminate(1); return null; }
    private static DeviceAccessPublicKey Public(KeyCredential key)
    {
        var buffer = key.RetrievePublicKey(CryptographicPublicKeyBlobType.X509SubjectPublicKeyInfo);
        CryptographicBuffer.CopyToByteArray(buffer, out var bytes);
        return new(Convert.ToBase64String(bytes), Convert.ToHexString(SHA256.HashData(bytes)));
    }
}
