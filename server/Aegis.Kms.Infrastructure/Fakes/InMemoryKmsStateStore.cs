using Aegis.Kms.Application.Abstractions;

namespace Aegis.Kms.Infrastructure.Fakes;

public sealed class InMemoryKmsStateStore : IKmsStateStore
{
    public ValueTask<bool> IsReadyAsync(CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(true);
}
