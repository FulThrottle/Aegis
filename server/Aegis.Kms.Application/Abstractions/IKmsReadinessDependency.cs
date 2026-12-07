namespace Aegis.Kms.Application.Abstractions;

public interface IKmsStateStore : IKmsReadinessDependency;

public interface IKmsKeyReleaseProvider : IKmsReadinessDependency;

public interface IKmsReadinessDependency
{
    ValueTask<bool> IsReadyAsync(CancellationToken cancellationToken = default);
}
