using Aegis.Application.Abstractions.Documents;
using Aegis.Domain.Documents;
using Aegis.Application.Abstractions.Cryptography;

namespace Aegis.Application.Abstractions.Messaging;

public sealed record AttachmentEnvelopeDecodeResult(
    AttachmentEnvelopeDecodeStatus Status,
    SecureDocumentDescriptor? Descriptor = null,
    EncryptedDocumentPayload? EncryptedPayload = null,
    string? FailureReason = null,
    IReadOnlyList<RecipientKeyEnvelope>? RecipientKeyEnvelopes = null)
{
    public bool Succeeded => Status == AttachmentEnvelopeDecodeStatus.Succeeded;

    public static AttachmentEnvelopeDecodeResult Success(
        SecureDocumentDescriptor descriptor,
        EncryptedDocumentPayload payload,
        IReadOnlyList<RecipientKeyEnvelope>? recipientKeyEnvelopes = null) =>
        new(AttachmentEnvelopeDecodeStatus.Succeeded, descriptor, payload, RecipientKeyEnvelopes: recipientKeyEnvelopes ?? []);

    public static AttachmentEnvelopeDecodeResult Failure(
        AttachmentEnvelopeDecodeStatus status,
        string reason) => new(status, FailureReason: reason);
}
