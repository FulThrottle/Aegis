using System.Security.Cryptography;
using Aegis.Application.Abstractions.SecureFiles;

namespace Aegis.Infrastructure.SecureFiles;

public sealed class RsaOaepKmsDataKeyWrapper : IKmsDataKeyWrapper
{
    public Task<KmsWrappedDataKey> WrapAsync(ReadOnlyMemory<byte> dataKey,
        PendingDocumentRegistration registration, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (dataKey.Length != 32 || registration.WrappingAlgorithm != "RSA-OAEP-256")
            throw new CryptographicException("The KMS wrapping context is invalid.");
        byte[] publicKey;
        try { publicKey = Convert.FromBase64String(registration.WrappingPublicKey); }
        catch (FormatException exception) { throw new CryptographicException("The KMS public key is invalid.", exception); }
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(publicKey, out var consumed);
            if (consumed != publicKey.Length || rsa.KeySize < 2048)
                throw new CryptographicException("The KMS public key is invalid.");
            return Task.FromResult(new KmsWrappedDataKey(registration.WrappingAlgorithm,
                rsa.Encrypt(dataKey.Span, RSAEncryptionPadding.OaepSHA256), registration.WrappingKeyId));
        }
        finally { CryptographicOperations.ZeroMemory(publicKey); }
    }
}
