using Aegis.Kms.Application.Abstractions;

namespace Aegis.Kms.Infrastructure.Fakes;

public sealed class UnavailableKeyReleaseProvider : IKmsKeyReleaseProvider
{
    public ValueTask<bool> IsReadyAsync(CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(false);
}
