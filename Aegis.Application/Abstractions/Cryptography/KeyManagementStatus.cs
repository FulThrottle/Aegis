namespace Aegis.Application.Abstractions.Cryptography;

public enum KeyManagementStatus
{
    Unknown = 0,
    Succeeded = 1,
    NotFound = 2,
    InvalidRequest = 3,
    Cancelled = 4,
    InternalError = 5,
    NotImplemented = 6,
    UnsupportedAlgorithm = 7
}
