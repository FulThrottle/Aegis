namespace Aegis.Application.Abstractions.Cryptography;

public enum RecipientKeyEnvelopeStatus
{
    Succeeded,
    RecipientKeyNotFound,
    RecipientKeyNotTrusted,
    RecipientKeyRevoked,
    SenderKeyNotTrusted,
    InvalidEnvelope,
    UnsupportedAlgorithm,
    AuthenticationFailed,
    InternalError
}
