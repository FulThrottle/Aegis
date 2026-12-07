namespace Aegis.Application.Abstractions.Messaging;

public enum AttachmentEnvelopeDecodeStatus
{
    Succeeded,
    InvalidPayload,
    UnsupportedVersion,
    PayloadTooLarge
}
