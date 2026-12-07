using Aegis.Application.Abstractions.SecureFiles;

namespace Aegis.Infrastructure.SecureFiles;

public interface IKmsDataKeyWrapper
{
    Task<KmsWrappedDataKey> WrapAsync(
        ReadOnlyMemory<byte> dataKey,
        PendingDocumentRegistration registration,
        CancellationToken cancellationToken = default);
}
