namespace Aegis.Application.Abstractions.Messaging;

public enum AttachmentPreparationStatus
{
    Succeeded,
    SourceNotFound,
    UnsupportedFormat,
    InvalidPayload,
    InternalError
}
