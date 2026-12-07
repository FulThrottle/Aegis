using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;

namespace Aegis.Application.Abstractions.SecureFiles;

public sealed record ProtectedDocumentSource(
    Stream Content,
    DocumentName DocumentName,
    DocumentContentType ContentType);

public interface IProtectedFileContentSource
{
    Task<ProtectedDocumentSource?> OpenDocumentAsync(string path, CancellationToken cancellationToken = default);
    Task<ProtectedPackage?> ReadPackageAsync(string path, CancellationToken cancellationToken = default);
}

public interface IProtectedFileWorkflow
{
    Task<OpenProtectedDocumentResult> OpenPackageAsync(OpenProtectedDocumentRequest request, CancellationToken cancellationToken = default) =>
        Task.FromResult(OpenProtectedDocumentResult.Failure(OpenProtectedDocumentStatus.UnsupportedPackage));
    Task<PrepareProtectedDocumentResult> SendStreamAsync(PrepareProtectedDocumentRequest request, CancellationToken cancellationToken = default) =>
        Task.FromResult(PrepareProtectedDocumentResult.Failure(PrepareProtectedDocumentStatus.InvalidSource));
    Task<KmsMutationResult> ConfirmElementDeliveryAsync(SecurePackageDescriptor descriptor, string eventId, OperationId operationId, CancellationToken cancellationToken = default) =>
        Task.FromResult(KmsMutationResult.Failure(KmsMutationStatus.TemporarilyUnavailable));
    Task<SecurePackageDescriptor?> RecoverDeliveryAsync(string packagePath, CancellationToken cancellationToken = default) => Task.FromResult<SecurePackageDescriptor?>(null);
    Task<ProtectedDocumentStatusSnapshot?> ReadStatusAsync(SecurePackageDescriptor descriptor, CancellationToken cancellationToken = default) => Task.FromResult<ProtectedDocumentStatusSnapshot?>(null);
    Task<KmsMutationResult> UpdateDeliveryAsync(SecurePackageDescriptor descriptor, string action, OperationId operationId, CancellationToken cancellationToken = default) =>
        Task.FromResult(KmsMutationResult.Failure(KmsMutationStatus.TemporarilyUnavailable));
    Task<PrepareProtectedDocumentResult> SendAsync(string sourcePath, string recipientId,
        DocumentAccessPolicy policy, OperationId operationId, CancellationToken cancellationToken = default);
    Task<OpenProtectedDocumentResult> OpenAsync(string packagePath, OperationId operationId,
        CancellationToken cancellationToken = default);
}
