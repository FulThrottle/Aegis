using Aegis.Application.Abstractions.Documents;
using Aegis.Domain.Documents;
using Aegis.Application.Abstractions.Cryptography;

namespace Aegis.Application.Abstractions.Messaging;

public interface IAttachmentEnvelopeCodec
{
    PreparedAttachment Encode(SecureDocumentDescriptor descriptor, EncryptedDocumentPayload payload);
    PreparedAttachment EncodeForRecipients(
        SecureDocumentDescriptor descriptor,
        EncryptedDocumentPayload payload,
        IReadOnlyCollection<RecipientKeyEnvelope> recipientKeyEnvelopes);
    AttachmentEnvelopeDecodeResult Decode(ReadOnlyMemory<byte> content);
}
