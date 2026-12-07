namespace Aegis.Application.Abstractions.Documents;

public enum OpenSecureDocumentStatus
{
    Unknown = 0,
    Succeeded = 1,
    AccessDenied = 2,
    Expired = 3,
    OneOpenAlreadyUsed = 4,
    InvalidPayload = 5,
    UnsupportedFormat = 6,
    Cancelled = 7,
    InternalError = 8,
    NotImplemented = 9
}
