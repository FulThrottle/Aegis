using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;

namespace Aegis.Application.SecureFiles;

public sealed class ProtectedFileWorkflow(IProtectedFileContentSource source,
    IPrepareProtectedDocumentWorkflow send, IOpenProtectedDocumentWorkflow open, IKmsPolicyClient? kms = null, ISecurePackageV3Codec? validator = null) : IProtectedFileWorkflow
{
    public Task<OpenProtectedDocumentResult> OpenPackageAsync(OpenProtectedDocumentRequest request, CancellationToken cancellationToken = default) =>
        open.OpenAsync(request, cancellationToken);
    public Task<PrepareProtectedDocumentResult> SendStreamAsync(PrepareProtectedDocumentRequest request, CancellationToken cancellationToken = default) =>
        send.PrepareAndSendAsync(request, cancellationToken);
    public Task<KmsMutationResult> ConfirmElementDeliveryAsync(SecurePackageDescriptor descriptor, string eventId, OperationId operationId, CancellationToken cancellationToken = default) =>
        kms is null || string.IsNullOrWhiteSpace(eventId) || !eventId.StartsWith('$')
            ? Task.FromResult(KmsMutationResult.Failure(KmsMutationStatus.InvalidState))
            : kms.ConfirmProtectedDeliveryAsync(new(descriptor.DocumentId, descriptor.GrantReference, eventId, operationId), cancellationToken);

    public Task<ProtectedDocumentStatusSnapshot?> ReadStatusAsync(SecurePackageDescriptor descriptor, CancellationToken cancellationToken = default) =>
        kms?.ReadStatusAsync(descriptor.DocumentId, cancellationToken) ?? Task.FromResult<ProtectedDocumentStatusSnapshot?>(null);
    public async Task<SecurePackageDescriptor?> RecoverDeliveryAsync(string packagePath, CancellationToken cancellationToken = default)
    {
        if (validator is null) return null;
        var package = await source.ReadPackageAsync(packagePath, cancellationToken);
        if (package is null) return null;
        var result = await validator.ValidateStructureAsync(package, cancellationToken);
        return result.Succeeded ? result.Descriptor : null;
    }
    public Task<KmsMutationResult> UpdateDeliveryAsync(SecurePackageDescriptor descriptor, string action, OperationId operationId, CancellationToken cancellationToken = default) =>
        kms is null ? Task.FromResult(KmsMutationResult.Failure(KmsMutationStatus.TemporarilyUnavailable)) : action switch
        {
            "confirm" => kms.ConfirmProtectedDeliveryAsync(new(descriptor.DocumentId, descriptor.GrantReference, "user-confirmed-element", operationId), cancellationToken),
            "failure" => kms.ReportProtectedDeliveryFailureAsync(new(descriptor.DocumentId, descriptor.GrantReference, "user-reported", operationId), cancellationToken),
            "revoke" => kms.RevokeProtectedDocumentAsync(new(descriptor.DocumentId, descriptor.GrantReference, "sender-request", operationId), cancellationToken),
            _ => Task.FromResult(KmsMutationResult.Failure(KmsMutationStatus.InvalidState))
        };

    public async Task<PrepareProtectedDocumentResult> SendAsync(string sourcePath, string recipientId,
        DocumentAccessPolicy policy, OperationId operationId, CancellationToken cancellationToken = default)
    {
        var document = await source.OpenDocumentAsync(sourcePath, cancellationToken);
        if (document is null) return PrepareProtectedDocumentResult.Failure(PrepareProtectedDocumentStatus.InvalidSource);
        await using (document.Content)
            return await send.PrepareAndSendAsync(new(document.Content, document.DocumentName,
                document.ContentType, policy, recipientId, operationId), cancellationToken);
    }

    public async Task<OpenProtectedDocumentResult> OpenAsync(string packagePath, OperationId operationId,
        CancellationToken cancellationToken = default)
    {
        var package = await source.ReadPackageAsync(packagePath, cancellationToken);
        return package is null
            ? OpenProtectedDocumentResult.Failure(OpenProtectedDocumentStatus.InvalidPackage)
            : await open.OpenAsync(new(package, operationId), cancellationToken);
    }
}
