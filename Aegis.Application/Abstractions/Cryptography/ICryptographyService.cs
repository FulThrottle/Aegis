namespace Aegis.Application.Abstractions.Cryptography;

public interface ICryptographyService
{
    Task<EncryptionResult> EncryptAsync(EncryptionRequest request, CancellationToken cancellationToken = default);

    Task<DecryptionResult> DecryptAsync(DecryptionRequest request, CancellationToken cancellationToken = default);
}
