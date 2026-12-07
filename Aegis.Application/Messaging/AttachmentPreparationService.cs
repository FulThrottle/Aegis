using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Abstractions.Messaging;

namespace Aegis.Application.Messaging;

public sealed class AttachmentPreparationService : IAttachmentPreparationService
{
    public const string SecureAttachmentContentType = JsonAttachmentEnvelopeCodec.SecureAttachmentContentType;
    private readonly ISecureDocumentService _secureDocumentService;
    private readonly IAttachmentEnvelopeCodec _envelopeCodec;

    public AttachmentPreparationService(ISecureDocumentService secureDocumentService)
        : this(secureDocumentService, new JsonAttachmentEnvelopeCodec()) { }

    public AttachmentPreparationService(ISecureDocumentService secureDocumentService, IAttachmentEnvelopeCodec envelopeCodec)
    {
        _secureDocumentService = secureDocumentService;
        _envelopeCodec = envelopeCodec;
    }

    public async Task<AttachmentPreparationResult> PrepareAsync(
        AttachmentPreparationRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var result = await _secureDocumentService.PrepareAsync(
            new PrepareDocumentRequest(request.SourcePath, request.AccessPolicy), cancellationToken);

        if (!result.Succeeded || result.Descriptor is null || result.EncryptedPayload is null)
        {
            return AttachmentPreparationResult.Failure(MapStatus(result.Status), result.FailureReason);
        }

        try
        {
            return AttachmentPreparationResult.Success(_envelopeCodec.Encode(result.Descriptor, result.EncryptedPayload));
        }
        catch (InvalidOperationException exception)
        {
            return AttachmentPreparationResult.Failure(AttachmentPreparationStatus.InvalidPayload, exception.Message);
        }
    }

    private static AttachmentPreparationStatus MapStatus(PrepareDocumentStatus status) => status switch
    {
        PrepareDocumentStatus.SourceNotFound => AttachmentPreparationStatus.SourceNotFound,
        PrepareDocumentStatus.UnsupportedFormat => AttachmentPreparationStatus.UnsupportedFormat,
        PrepareDocumentStatus.InvalidPayload => AttachmentPreparationStatus.InvalidPayload,
        _ => AttachmentPreparationStatus.InternalError
    };
}
