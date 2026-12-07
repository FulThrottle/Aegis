namespace Aegis.Application.Abstractions.Cryptography;

public enum EncryptionStatus
{
    Unknown = 0,
    Succeeded = 1,
    Cancelled = 2,
    InvalidKey = 3,
    InvalidPayload = 4,
    UnsupportedAlgorithm = 5,
    InternalError = 6,
    AuthenticationFailed = 7,
    NotImplemented = 8
}
