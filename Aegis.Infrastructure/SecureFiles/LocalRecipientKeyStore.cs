using System.Security.Cryptography;
using System.Text;
using Aegis.Application.Abstractions.SecureFiles;

namespace Aegis.Infrastructure.SecureFiles;

public sealed class LocalRecipientKeyStore(string root, Func<string?> activeAccount) : IRecipientPrivateKeyProvider
{
    public const string Algorithm = "RSA-OAEP-256-RECIPIENT";
    private static readonly byte[] Entropy = "AegisSandbox.RecipientKeys.v1"u8.ToArray();
    private readonly SemaphoreSlim _gate = new(1, 1);

    public async Task<PublicRecipientKey> GetOrCreatePublicKeyAsync(string accountId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(accountId);
        await _gate.WaitAsync(cancellationToken);
        try
        {
            using var rsa = await LoadAsync(accountId, create: true, cancellationToken);
            var publicKey = rsa.ExportSubjectPublicKeyInfo();
            return new(accountId, Fingerprint(publicKey), Algorithm, Convert.ToBase64String(publicKey));
        }
        finally { _gate.Release(); }
    }

    public async Task<byte[]> UnwrapAsync(ReleaseMaterial release, SecurePackageDescriptor document,
        CancellationToken cancellationToken = default)
    {
        if (release.WrappingAlgorithm != Algorithm || release.ExpiresAt <= DateTimeOffset.UtcNow)
            throw new CryptographicException("Recipient release is invalid.");
        var account = activeAccount();
        if (string.IsNullOrWhiteSpace(account)) throw new CryptographicException("An active recipient session is required.");
        await _gate.WaitAsync(cancellationToken);
        byte[]? unwrapped = null;
        byte[]? encrypted = null;
        try
        {
            using var rsa = await LoadAsync(account, create: false, cancellationToken);
            if (Fingerprint(rsa.ExportSubjectPublicKeyInfo()) != release.WrappingKeyId)
                throw new CryptographicException("The release is not encrypted for this recipient key.");
            encrypted = release.Content;
            unwrapped = rsa.Decrypt(encrypted, RSAEncryptionPadding.OaepSHA256);
            var binding = Binding(document);
            if (unwrapped.Length != 64 || !CryptographicOperations.FixedTimeEquals(unwrapped.AsSpan(32), binding))
                throw new CryptographicException("Recipient release binding failed.");
            return unwrapped.AsSpan(0, 32).ToArray();
        }
        finally
        {
            if (unwrapped is not null) CryptographicOperations.ZeroMemory(unwrapped);
            if (encrypted is not null) CryptographicOperations.ZeroMemory(encrypted);
            _gate.Release();
        }
    }

    private async Task<RSA> LoadAsync(string account, bool create, CancellationToken cancellationToken)
    {
        var path = Path.Combine(Path.GetFullPath(root), Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(account))) + ".dat");
        var rsa = RSA.Create();
        byte[]? privateKey = null;
        byte[]? protectedKey = null;
        try
        {
            if (File.Exists(path))
            {
                protectedKey = await File.ReadAllBytesAsync(path, cancellationToken);
                privateKey = Aegis.Infrastructure.Cryptography.ProtectedKeyMaterialProtector.CurrentUserDataProtection.Unprotect(protectedKey, Entropy);
                rsa.ImportPkcs8PrivateKey(privateKey, out var used);
                if (used != privateKey.Length || rsa.KeySize < 2048) throw new CryptographicException("Invalid local key.");
            }
            else
            {
                if (!create) throw new CryptographicException("Recipient private key is unavailable.");
                rsa.KeySize = 3072;
                privateKey = rsa.ExportPkcs8PrivateKey();
                protectedKey = Aegis.Infrastructure.Cryptography.ProtectedKeyMaterialProtector.CurrentUserDataProtection.Protect(privateKey, Entropy);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                var temporary = path + "." + Guid.NewGuid().ToString("N") + ".partial";
                try
                {
                    await File.WriteAllBytesAsync(temporary, protectedKey, cancellationToken);
                    File.Move(temporary, path, overwrite: false);
                }
                finally { if (File.Exists(temporary)) File.Delete(temporary); }
            }
            return rsa;
        }
        catch { rsa.Dispose(); throw; }
        finally
        {
            if (privateKey is not null) CryptographicOperations.ZeroMemory(privateKey);
            if (protectedKey is not null) CryptographicOperations.ZeroMemory(protectedKey);
        }
    }

    public static string Fingerprint(byte[] publicKey) => Convert.ToBase64String(SHA256.HashData(publicKey))
        .TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Binding(SecurePackageDescriptor document) => SHA256.HashData(Encoding.UTF8.GetBytes(
        $"Aegis.Recipient.v1\n{document.DocumentId.Value}\n{document.GrantReference.Value}\n{document.PolicyDigest.Value}\n{document.RegistrationContextDigest.Value}"));
}
