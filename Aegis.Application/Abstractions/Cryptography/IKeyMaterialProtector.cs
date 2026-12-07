using Aegis.Domain.Cryptography;

namespace Aegis.Application.Abstractions.Cryptography;

public interface IKeyMaterialProtector
{
    Task<EncryptionResult> ProtectAsync(KeyId keyId, byte[] keyMaterial, CancellationToken cancellationToken = default);

    Task<DecryptionResult> UnprotectAsync(KeyId keyId, byte[] protectedKeyMaterial, CancellationToken cancellationToken = default);
}
