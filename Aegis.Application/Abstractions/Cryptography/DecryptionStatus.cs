namespace Aegis.Application.Abstractions.Cryptography;

public enum DecryptionStatus
{
    Unknown = 0,
    Succeeded = 1,
    Cancelled = 2,
    InvalidKey = 3,
    InvalidPayload = 4,
    AuthenticationFailed = 5,
    UnsupportedAlgorithm = 6,
    InternalError = 7,
    NotImplemented = 8
}
