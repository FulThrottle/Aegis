using Aegis.Domain.Cryptography;

namespace Aegis.Application.Abstractions.Cryptography;

public interface IKeyManagementService
{
    Task<KeyManagementResult> CreateKeyAsync(CreateKeyRequest request, CancellationToken cancellationToken = default);

    Task<KeyManagementResult> GetActiveKeyAsync(KeyScope scope, CancellationToken cancellationToken = default);

    Task<KeyManagementResult> RotateKeyAsync(KeyScope scope, CancellationToken cancellationToken = default);
}
