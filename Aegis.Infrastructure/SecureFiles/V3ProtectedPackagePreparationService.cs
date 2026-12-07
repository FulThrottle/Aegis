using System.Security.Cryptography;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Application.Abstractions.SecureFiles;

namespace Aegis.Infrastructure.SecureFiles;

public sealed class V3ProtectedPackagePreparationService : IProtectedPackagePreparationService
{
    private readonly IKmsPolicyClient _kms;
    private readonly IKmsDataKeyWrapper _keyWrapper;
    private readonly IDocumentDataKeyFactory _keyFactory;
    private readonly ISecureRandomProvider _random;
    private readonly InnerDocumentPayloadCodec _innerCodec;
    private readonly SecurePackageV3Codec _packageCodec;

    public V3ProtectedPackagePreparationService(
        IKmsPolicyClient kms,
        IKmsDataKeyWrapper keyWrapper,
        IDocumentDataKeyFactory keyFactory,
        ISecureRandomProvider random,
        InnerDocumentPayloadCodec innerCodec,
        SecurePackageV3Codec packageCodec)
    {
        _kms = kms;
        _keyWrapper = keyWrapper;
        _keyFactory = keyFactory;
        _random = random;
        _innerCodec = innerCodec;
        _packageCodec = packageCodec;
    }

    public async Task<ProtectedPackagePreparationResult> PrepareAsync(
        ProtectedPackagePreparationRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!request.Plaintext.CanRead)
        {
            return ProtectedPackagePreparationResult.Failure("The plaintext stream is not readable.");
        }

        byte[]? plaintext = null;
        byte[]? innerPayload = null;
        byte[]? ciphertext = null;
        byte[]? tag = null;
        DocumentDataKeyLease? keyLease = null;
        try
        {
            plaintext = await ReadBoundedAsync(request.Plaintext, cancellationToken);
            innerPayload = _innerCodec.Write(new InnerDocumentPayload(
                request.DocumentName,
                request.ContentType,
                plaintext));
            if (innerPayload.Length > SecurePackageV3Codec.MaximumCiphertextLength)
            {
                return ProtectedPackagePreparationResult.Failure("The protected document exceeds the v3 size limit.");
            }

            var begin = await _kms.BeginProtectedDocumentRegistrationAsync(
                new BeginProtectedDocumentRegistrationRequest(request.RecipientId, request.AccessPolicy,
                    request.OperationId, request.ContentType, innerPayload.Length), cancellationToken);
            if (!begin.Succeeded || begin.Registration is null)
                return ProtectedPackagePreparationResult.Failure(begin.FailureReason ?? "Document registration could not begin.");

            var registration = begin.Registration;
            var header = new SecurePackageV3Header(
                registration.Descriptor.DocumentId,
                registration.Descriptor.GrantReference,
                registration.Descriptor.PolicyDigest,
                registration.Descriptor.RegistrationContextDigest,
                innerPayload.Length,
                registration.CreatedAt);
            var context = _packageCodec.CreateEncryptionContext(header, innerPayload.Length);

            keyLease = _keyFactory.Create();
            var nonce = _random.GetBytes(SecurePackageV3Codec.NonceLength);
            if (nonce.Length != SecurePackageV3Codec.NonceLength)
            {
                return ProtectedPackagePreparationResult.Failure("Secure random provider returned an invalid nonce length.");
            }

            ciphertext = new byte[innerPayload.Length];
            tag = new byte[SecurePackageV3Codec.TagLength];
            var key = keyLease.DangerousGetKeyMaterial();
            using (var aes = new AesGcm(key, SecurePackageV3Codec.TagLength))
            {
                aes.Encrypt(nonce, innerPayload, ciphertext, tag, context.Aad);
            }

            cancellationToken.ThrowIfCancellationRequested();
            var wrappedKey = await _keyWrapper.WrapAsync(key, registration, cancellationToken);
            if (!StringComparer.Ordinal.Equals(wrappedKey.WrappingKeyId, registration.WrappingKeyId))
                return ProtectedPackagePreparationResult.Failure("The KMS wrapping key does not match the registration.");
            var package = _packageCodec.Write(context, nonce, ciphertext, tag);
            var packageDigest = ToBase64Url(SHA256.HashData(package.Content));
            var aadDigest = ToBase64Url(SHA256.HashData(context.Aad));
            var complete = await _kms.RegisterProtectedDocumentAsync(
                new RegisterProtectedDocumentRequest(
                    registration.RegistrationId,
                    registration.Descriptor,
                    request.RecipientId,
                    request.AccessPolicy,
                    wrappedKey,
                    request.OperationId,
                    packageDigest,
                    aadDigest,
                    ciphertext.Length),
                cancellationToken);
            return complete.Succeeded
                ? ProtectedPackagePreparationResult.Success(package, registration.Descriptor)
                : ProtectedPackagePreparationResult.Failure(complete.FailureReason ?? "Document registration failed.");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            return ProtectedPackagePreparationResult.Failure("Protected package preparation failed.");
        }
        finally
        {
            keyLease?.Dispose();
            Zero(plaintext);
            Zero(innerPayload);
            Zero(ciphertext);
            Zero(tag);
        }
    }

    private static async Task<byte[]> ReadBoundedAsync(Stream source, CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        try
        {
            while (true)
            {
                var read = await source.ReadAsync(chunk, cancellationToken);
                if (read == 0)
                {
                    break;
                }

                if (buffer.Length + read > SecurePackageV3Codec.MaximumCiphertextLength)
                {
                    throw new InvalidDataException("The plaintext exceeds the v3 size limit.");
                }

                await buffer.WriteAsync(chunk.AsMemory(0, read), cancellationToken);
            }

            return buffer.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(chunk);
            if (buffer.TryGetBuffer(out var segment) && segment.Array is not null)
            {
                CryptographicOperations.ZeroMemory(segment.Array.AsSpan(0, checked((int)buffer.Length)));
            }
        }
    }

    private static string ToBase64Url(byte[] value) =>
        Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static void Zero(byte[]? value)
    {
        if (value is not null)
        {
            CryptographicOperations.ZeroMemory(value);
        }
    }
}
