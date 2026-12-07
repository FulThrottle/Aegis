using System.Security.Cryptography;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Cryptography;

namespace Aegis.Infrastructure.Cryptography;

public sealed class AesGcmCryptographyService : ICryptographyService
{
    private const int Aes256KeySizeBytes = 32;
    private const int NonceSizeBytes = 12;
    private const int AuthenticationTagSizeBytes = 16;

    private readonly ISecureRandomProvider _secureRandomProvider;

    public AesGcmCryptographyService()
        : this(new DotNetSecureRandomProvider())
    {
    }

    public AesGcmCryptographyService(ISecureRandomProvider secureRandomProvider)
    {
        _secureRandomProvider = secureRandomProvider;
    }

    public Task<EncryptionResult> EncryptAsync(EncryptionRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        if (!IsSupportedAlgorithm(request.Policy.AlgorithmName))
        {
            return Task.FromResult(EncryptionResult.Unsupported("Only AES-256-GCM is supported."));
        }

        if (!IsSupportedKey(request.KeyMaterial))
        {
            return Task.FromResult(EncryptionResult.InvalidKey("AES-256-GCM requires a 256-bit key."));
        }

        if (request.Plaintext is null)
        {
            return Task.FromResult(EncryptionResult.InvalidPayload("Plaintext payload is required."));
        }

        try
        {
            var nonce = _secureRandomProvider.GetBytes(NonceSizeBytes);
            if (nonce.Length != NonceSizeBytes)
            {
                return Task.FromResult(EncryptionResult.InternalError("Secure random provider returned an invalid nonce length."));
            }

            var ciphertext = new byte[request.Plaintext.Length];
            var authenticationTag = new byte[AuthenticationTagSizeBytes];

            using var aesGcm = new AesGcm(request.KeyMaterial, AuthenticationTagSizeBytes);
            aesGcm.Encrypt(nonce, request.Plaintext, ciphertext, authenticationTag);

            return Task.FromResult(
                EncryptionResult.Success(
                    ciphertext,
                    nonce,
                    authenticationTag,
                    request.Policy.PayloadVersion,
                    request.Policy.AlgorithmName));
        }
        catch (CryptographicException ex)
        {
            return Task.FromResult(EncryptionResult.InternalError(ex.Message));
        }
    }

    public Task<DecryptionResult> DecryptAsync(DecryptionRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        if (!IsSupportedAlgorithm(request.AlgorithmName))
        {
            return Task.FromResult(DecryptionResult.Unsupported("Only AES-256-GCM is supported."));
        }

        if (request.PayloadVersion != EncryptedPayloadVersion.Current)
        {
            return Task.FromResult(DecryptionResult.InvalidPayload("Encrypted payload version is not supported."));
        }

        if (!IsSupportedKey(request.KeyMaterial))
        {
            return Task.FromResult(DecryptionResult.InvalidKey("AES-256-GCM requires a 256-bit key."));
        }

        if (request.Ciphertext is null || request.Nonce is null || request.AuthenticationTag is null)
        {
            return Task.FromResult(DecryptionResult.InvalidPayload("Ciphertext, nonce, and authentication tag are required."));
        }

        if (request.Nonce.Length != NonceSizeBytes || request.AuthenticationTag.Length != AuthenticationTagSizeBytes)
        {
            return Task.FromResult(DecryptionResult.InvalidPayload("Ciphertext payload has invalid AES-GCM metadata."));
        }

        try
        {
            var plaintext = new byte[request.Ciphertext.Length];

            using var aesGcm = new AesGcm(request.KeyMaterial, AuthenticationTagSizeBytes);
            aesGcm.Decrypt(request.Nonce, request.Ciphertext, request.AuthenticationTag, plaintext);

            return Task.FromResult(DecryptionResult.Success(plaintext));
        }
        catch (CryptographicException)
        {
            return Task.FromResult(DecryptionResult.AuthenticationFailed("AES-GCM authentication failed."));
        }
    }

    private static bool IsSupportedAlgorithm(AlgorithmName algorithmName) =>
        string.Equals(algorithmName.Value, AlgorithmName.Aes256Gcm.Value, StringComparison.Ordinal);

    private static bool IsSupportedKey(byte[]? keyMaterial) =>
        keyMaterial is { Length: Aes256KeySizeBytes };
}
