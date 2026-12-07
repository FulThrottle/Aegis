using System.Security.Cryptography;
using Aegis.Kms.Application.Keys;

namespace Aegis.Kms.Infrastructure.Keys;

public sealed class DevelopmentRsaOaepKeyProvider(
    string privateKeyPath,
    string keyId) : IKmsKeyProvider
{
    public const string Algorithm = "RSA-OAEP-256";

    public async ValueTask<bool> IsReadyAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            using var rsa = await LoadPrivateKeyAsync(cancellationToken);
            return rsa.KeySize >= 2048;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or CryptographicException)
        {
            return false;
        }
    }

    public async ValueTask<KeyProviderDescriptor?> GetDescriptorAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            using var rsa = await LoadPrivateKeyAsync(cancellationToken);
            if (rsa.KeySize < 2048)
            {
                return null;
            }

            return new(keyId, Algorithm, Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo()));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or CryptographicException)
        {
            return null;
        }
    }

    public async ValueTask<KeyUnwrapResult> UnwrapAsync(
        WrappedDocumentKey wrappedKey,
        CancellationToken cancellationToken = default)
    {
        if (!StringComparer.Ordinal.Equals(wrappedKey.KeyId, keyId) ||
            !StringComparer.Ordinal.Equals(wrappedKey.Algorithm, Algorithm))
        {
            return new(KeyUnwrapStatus.UnsupportedKeyOrAlgorithm);
        }

        try
        {
            using var rsa = await LoadPrivateKeyAsync(cancellationToken);
            if (rsa.KeySize < 2048)
            {
                return new(KeyUnwrapStatus.ProviderUnavailable);
            }

            var material = rsa.Decrypt(wrappedKey.Content, RSAEncryptionPadding.OaepSHA256);
            if (material.Length != 32)
            {
                CryptographicOperations.ZeroMemory(material);
                return new(KeyUnwrapStatus.InvalidWrappedKey);
            }

            return new(KeyUnwrapStatus.Succeeded, new KeyMaterialLease(material));
        }
        catch (CryptographicException)
        {
            return new(KeyUnwrapStatus.InvalidWrappedKey);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return new(KeyUnwrapStatus.ProviderUnavailable);
        }
    }

    private async Task<RSA> LoadPrivateKeyAsync(CancellationToken cancellationToken)
    {
        var pem = await File.ReadAllTextAsync(privateKeyPath, cancellationToken);
        var rsa = RSA.Create();
        try
        {
            rsa.ImportFromPem(pem);
            return rsa;
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }

    private sealed class KeyMaterialLease(byte[] material) : IKeyMaterialLease
    {
        private readonly byte[] _material = material;

        public ReadOnlyMemory<byte> Material => _material;
        public bool IsDisposed { get; private set; }

        public void Dispose()
        {
            if (IsDisposed)
            {
                return;
            }

            CryptographicOperations.ZeroMemory(_material);
            IsDisposed = true;
        }
    }
}
