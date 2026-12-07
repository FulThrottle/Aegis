using System.Security.Cryptography;
using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;

namespace Aegis.Infrastructure.SecureFiles;

public sealed class V3SecurePackageOpener(
    SecurePackageV3Codec packageCodec,
    InnerDocumentPayloadCodec innerCodec,
    IRecipientPrivateKeyProvider recipientKeys) : ISecurePackageOpener
{
    public async Task<SecurePackageOpenResult> OpenAsync(
        ProtectedPackage package,
        ReleaseMaterial releaseMaterial,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(package);
        ArgumentNullException.ThrowIfNull(releaseMaterial);

        byte[]? key = null;
        byte[]? nonce = null;
        byte[]? ciphertext = null;
        byte[]? tag = null;
        byte[]? aad = null;
        byte[]? plaintext = null;
        byte[]? preview = null;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (releaseMaterial.ExpiresAt <= DateTimeOffset.UtcNow)
            {
                return SecurePackageOpenResult.Failure("The key release has expired.");
            }

            var parsed = packageCodec.Read(package, cancellationToken);
            if (!parsed.Succeeded || parsed.Header is null)
            {
                return SecurePackageOpenResult.Failure("The protected package is invalid.");
            }

            key = await recipientKeys.UnwrapAsync(releaseMaterial, new SecurePackageDescriptor(
                parsed.Header.DocumentId, parsed.Header.GrantReference, parsed.Header.PolicyDigest,
                parsed.Header.RegistrationContextDigest), cancellationToken);
            nonce = parsed.Nonce;
            ciphertext = parsed.Ciphertext;
            tag = parsed.Tag;
            aad = parsed.Aad;
            if (key.Length != 32 || nonce is null || ciphertext is null || tag is null || aad is null)
            {
                return SecurePackageOpenResult.Failure("The release material is invalid.");
            }

            plaintext = new byte[ciphertext.Length];
            using (var aes = new AesGcm(key, SecurePackageV3Codec.TagLength))
            {
                aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            }

            var inner = innerCodec.Read(plaintext);
            if (!inner.Succeeded || inner.Payload is null)
            {
                return SecurePackageOpenResult.Failure("The protected document payload is invalid.");
            }

            preview = inner.Payload.Content;
            var stream = new ZeroingReadOnlyMemoryStream(preview);
            preview = null;
            var session = new DocumentPreviewSession(
                parsed.Header.DocumentId,
                inner.Payload.ContentType,
                stream,
                new DocumentAccessPolicy());
            return SecurePackageOpenResult.Success(session);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (CryptographicException)
        {
            return SecurePackageOpenResult.Failure("The protected package failed authentication.");
        }
        catch (Exception)
        {
            return SecurePackageOpenResult.Failure("The protected document could not be opened.");
        }
        finally
        {
            Zero(key);
            Zero(nonce);
            Zero(ciphertext);
            Zero(tag);
            Zero(aad);
            Zero(plaintext);
            Zero(preview);
        }
    }

    private static void Zero(byte[]? value)
    {
        if (value is not null)
        {
            CryptographicOperations.ZeroMemory(value);
        }
    }
}
