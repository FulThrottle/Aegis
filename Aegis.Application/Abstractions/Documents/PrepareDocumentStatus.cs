namespace Aegis.Application.Abstractions.Documents;

public enum PrepareDocumentStatus
{
    Unknown = 0,
    Succeeded = 1,
    SourceNotFound = 2,
    AccessDenied = 3,
    UnsupportedFormat = 4,
    InvalidPayload = 5,
    Cancelled = 6,
    InternalError = 7,
    NotImplemented = 8
}
