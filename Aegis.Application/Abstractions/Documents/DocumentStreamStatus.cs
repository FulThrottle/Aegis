namespace Aegis.Application.Abstractions.Documents;

public enum DocumentStreamStatus
{
    Unknown = 0,
    Succeeded = 1,
    SourceNotFound = 2,
    AccessDenied = 3,
    UnsupportedFormat = 4,
    Cancelled = 5,
    InternalError = 6
}
