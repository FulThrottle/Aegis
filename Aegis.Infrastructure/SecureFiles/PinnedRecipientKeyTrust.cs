using System.Security.Cryptography;
using System.Text;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Infrastructure.Cryptography;

namespace Aegis.Infrastructure.SecureFiles;

/// <summary>First-use trust in the authenticated directory, then a protected local pin. No silent rotation.</summary>
public sealed class PinnedRecipientKeyTrust(string root)
{
    private static readonly byte[] Entropy = "AegisSandbox.RecipientPins.v1"u8.ToArray();
    private readonly SemaphoreSlim _gate = new(1, 1);
    public async Task<bool> VerifyAsync(string recipient, PendingDocumentRegistration registration, CancellationToken cancellationToken)
    {
        if (registration.WrappingAlgorithm != LocalRecipientKeyStore.Algorithm) return false;
        byte[] publicKey;
        try
        {
            publicKey = Convert.FromBase64String(registration.WrappingPublicKey);
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(publicKey, out var used);
            if (used != publicKey.Length || rsa.KeySize is < 2048 or > 4096 ||
                LocalRecipientKeyStore.Fingerprint(publicKey) != registration.WrappingKeyId) return false;
        }
        catch (Exception e) when (e is FormatException or CryptographicException) { return false; }
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var path = Path.Combine(Path.GetFullPath(root), Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(recipient))) + ".pin");
            var pin = Encoding.UTF8.GetBytes(registration.WrappingKeyId);
            if (File.Exists(path))
            {
                var stored = ProtectedKeyMaterialProtector.CurrentUserDataProtection.Unprotect(await File.ReadAllBytesAsync(path, cancellationToken), Entropy);
                try { return CryptographicOperations.FixedTimeEquals(pin, stored); }
                finally { CryptographicOperations.ZeroMemory(stored); }
            }
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var temporary = path + "." + Guid.NewGuid().ToString("N") + ".partial";
            try
            {
                await File.WriteAllBytesAsync(temporary, ProtectedKeyMaterialProtector.CurrentUserDataProtection.Protect(pin, Entropy), cancellationToken);
                File.Move(temporary, path, overwrite: false);
                return true;
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException) { return false; }
        finally { _gate.Release(); }
    }
}
