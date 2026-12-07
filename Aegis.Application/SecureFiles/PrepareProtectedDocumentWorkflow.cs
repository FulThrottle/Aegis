using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.SecureFiles;

namespace Aegis.Application.SecureFiles;

public sealed class PrepareProtectedDocumentWorkflow : IPrepareProtectedDocumentWorkflow
{
    private readonly IProtectedActionGate _protectedActionGate;
    private readonly IProtectedPackagePreparationService _preparationService;
    private readonly IProtectedPackageHandoff _handoff;
    private readonly IKmsPolicyClient _kms;

    public PrepareProtectedDocumentWorkflow(
        IProtectedActionGate protectedActionGate,
        IProtectedPackagePreparationService preparationService,
        IProtectedPackageHandoff handoff,
        IKmsPolicyClient kms)
    {
        _protectedActionGate = protectedActionGate;
        _preparationService = preparationService;
        _handoff = handoff;
        _kms = kms;
    }

    public async Task<PrepareProtectedDocumentResult> PrepareAndSendAsync(
        PrepareProtectedDocumentRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!request.Plaintext.CanRead)
        {
            return PrepareProtectedDocumentResult.Failure(
                PrepareProtectedDocumentStatus.InvalidSource,
                "The document stream is not readable.");
        }

        if (request.ContentType != Domain.Documents.DocumentContentType.PlainText &&
            request.ContentType != Domain.Documents.DocumentContentType.Pdf &&
            request.ContentType != Domain.Documents.DocumentContentType.Docx &&
            request.ContentType != Domain.Documents.DocumentContentType.Xlsx)
        {
            return PrepareProtectedDocumentResult.Failure(
                PrepareProtectedDocumentStatus.UnsupportedFormat,
                "Only TXT, PDF, DOCX, and XLSX are supported.");
        }

        var gate = await _protectedActionGate.AuthenticateForProtectedActionAsync(
            new ProtectedActionRequest("Authenticate before preparing a protected document."),
            cancellationToken);
        if (!gate.Succeeded)
        {
            return PrepareProtectedDocumentResult.Failure(
                PrepareProtectedDocumentStatus.AuthenticationDenied,
                gate.FailureReason);
        }

        var preparation = await _preparationService.PrepareAsync(
            new ProtectedPackagePreparationRequest(
                request.Plaintext,
                request.DocumentName,
                request.ContentType,
                request.AccessPolicy,
                request.RecipientId,
                request.OperationId),
            cancellationToken);
        if (!preparation.Succeeded || preparation.Package is null || preparation.Descriptor is null)
        {
            return PrepareProtectedDocumentResult.Failure(
                PrepareProtectedDocumentStatus.PreparationFailed,
                preparation.FailureReason);
        }

        var handoff = await _handoff.SendAsync(preparation.Package, cancellationToken);
        if (!handoff.Succeeded)
        {
            _ = await _kms.ReportProtectedDeliveryFailureAsync(new(
                preparation.Descriptor.DocumentId, preparation.Descriptor.GrantReference,
                "handoff_failed", request.OperationId), cancellationToken);
            return PrepareProtectedDocumentResult.HandoffFailure(
                preparation.Package, preparation.Descriptor, handoff.FailureReason);
        }

        if (handoff.RequiresUserDeliveryConfirmation)
            return PrepareProtectedDocumentResult.PendingDelivery(preparation.Package, preparation.Descriptor,
                "The protected file is ready. Attach it in Element, then confirm delivery.", handoff.StagedPath);

        if (string.IsNullOrWhiteSpace(handoff.DeliveryReceiptReference))
        {
            _ = await _kms.ReportProtectedDeliveryFailureAsync(new(
                preparation.Descriptor.DocumentId, preparation.Descriptor.GrantReference,
                "receipt_missing", request.OperationId), cancellationToken);
            return PrepareProtectedDocumentResult.PendingDelivery(preparation.Package, preparation.Descriptor,
                "The protected handoff did not return a delivery receipt.");
        }
        var confirmed = await _kms.ConfirmProtectedDeliveryAsync(new(
            preparation.Descriptor.DocumentId, preparation.Descriptor.GrantReference,
            handoff.DeliveryReceiptReference, request.OperationId), cancellationToken);
        return confirmed.Succeeded
            ? PrepareProtectedDocumentResult.Success(preparation.Package)
            : PrepareProtectedDocumentResult.Failure(PrepareProtectedDocumentStatus.KmsRegistrationFailed,
                confirmed.FailureReason ?? "Delivery could not be confirmed with KMS.");
    }
}
