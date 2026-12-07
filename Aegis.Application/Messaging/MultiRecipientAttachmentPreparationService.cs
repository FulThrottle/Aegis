using Aegis.Application.Abstractions.Cryptography;
using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Abstractions.Messaging;
using Aegis.Domain.Cryptography;

namespace Aegis.Application.Messaging;

public sealed class MultiRecipientAttachmentPreparationService : IMultiRecipientAttachmentPreparationService
{
    private readonly ISecureDocumentService _documentService;
    private readonly IKeyManagementService _keyManagementService;
    private readonly IRecipientKeyEnvelopeService _recipientKeyEnvelopeService;
    private readonly IAttachmentEnvelopeCodec _codec;

    public MultiRecipientAttachmentPreparationService(
        ISecureDocumentService documentService,
        IKeyManagementService keyManagementService,
        IRecipientKeyEnvelopeService recipientKeyEnvelopeService,
        IAttachmentEnvelopeCodec codec)
    {
        _documentService = documentService;
        _keyManagementService = keyManagementService;
        _recipientKeyEnvelopeService = recipientKeyEnvelopeService;
        _codec = codec;
    }

    public async Task<AttachmentPreparationResult> PrepareAsync(
        MultiRecipientAttachmentPreparationRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Recipients is null || request.Recipients.Count == 0)
            return AttachmentPreparationResult.Failure(AttachmentPreparationStatus.InvalidPayload, "At least one trusted recipient is required.");
        if (request.Recipients.Distinct().Count() != request.Recipients.Count)
            return AttachmentPreparationResult.Failure(AttachmentPreparationStatus.InvalidPayload, "Duplicate recipient key targets are not allowed.");

        var prepared = await _documentService.PrepareAsync(
            new PrepareDocumentRequest(request.SourcePath, request.AccessPolicy), cancellationToken);
        if (!prepared.Succeeded || prepared.Descriptor is null || prepared.EncryptedPayload is null)
            return AttachmentPreparationResult.Failure(MapStatus(prepared.Status), prepared.FailureReason);

        var key = await _keyManagementService.GetActiveKeyAsync(KeyScope.LocalUser, cancellationToken);
        if (!key.Succeeded || key.KeyHandle is null || key.KeyHandle.KeyId != prepared.EncryptedPayload.KeyId)
            return AttachmentPreparationResult.Failure(AttachmentPreparationStatus.InternalError,
                "The active document key does not match the encrypted attachment.");

        var envelopes = new List<RecipientKeyEnvelope>(request.Recipients.Count);
        foreach (var recipient in request.Recipients)
        {
            var wrapped = await _recipientKeyEnvelopeService.WrapAsync(
                new WrapKeyForRecipientRequest(recipient.RecipientId, recipient.RecipientKeyId,
                    key.KeyHandle.KeyId, key.KeyHandle.KeyMaterial), cancellationToken);
            if (!wrapped.Succeeded || wrapped.Envelope is null)
                return AttachmentPreparationResult.Failure(AttachmentPreparationStatus.InvalidPayload,
                    wrapped.FailureReason ?? $"Document key could not be wrapped for {recipient.RecipientId}.");
            envelopes.Add(wrapped.Envelope);
        }

        return AttachmentPreparationResult.Success(
            _codec.EncodeForRecipients(prepared.Descriptor, prepared.EncryptedPayload, envelopes));
    }

    private static AttachmentPreparationStatus MapStatus(PrepareDocumentStatus status) => status switch
    {
        PrepareDocumentStatus.SourceNotFound => AttachmentPreparationStatus.SourceNotFound,
        PrepareDocumentStatus.UnsupportedFormat => AttachmentPreparationStatus.UnsupportedFormat,
        PrepareDocumentStatus.InvalidPayload => AttachmentPreparationStatus.InvalidPayload,
        _ => AttachmentPreparationStatus.InternalError
    };
}
