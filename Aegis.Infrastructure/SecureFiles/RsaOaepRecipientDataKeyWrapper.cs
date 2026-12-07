using System.Security.Cryptography;
using Aegis.Application.Abstractions.SecureFiles;

namespace Aegis.Infrastructure.SecureFiles;

public sealed class RsaOaepRecipientDataKeyWrapper : IKmsDataKeyWrapper
{
    public Task<KmsWrappedDataKey> WrapAsync(ReadOnlyMemory<byte> dataKey, PendingDocumentRegistration registration,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (dataKey.Length != 32 || registration.WrappingAlgorithm != LocalRecipientKeyStore.Algorithm)
            throw new CryptographicException("An authenticated recipient wrapping context is required.");
        var publicKey = Convert.FromBase64String(registration.WrappingPublicKey);
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(publicKey, out var consumed);
        if (consumed != publicKey.Length || rsa.KeySize < 2048 || LocalRecipientKeyStore.Fingerprint(publicKey) != registration.WrappingKeyId)
            throw new CryptographicException("Recipient key fingerprint is invalid.");
        var payload = new byte[64];
        try
        {
            dataKey.CopyTo(payload);
            LocalRecipientKeyStore.Binding(registration.Descriptor).CopyTo(payload, 32);
            return Task.FromResult(new KmsWrappedDataKey(LocalRecipientKeyStore.Algorithm,
                rsa.Encrypt(payload, RSAEncryptionPadding.OaepSHA256), registration.WrappingKeyId));
        }
        finally { CryptographicOperations.ZeroMemory(payload); }
    }
}
