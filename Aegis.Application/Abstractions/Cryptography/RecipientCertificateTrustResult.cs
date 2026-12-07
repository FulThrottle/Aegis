using Aegis.Domain.Messaging;

namespace Aegis.Application.Abstractions.Cryptography;

public sealed record RecipientCertificateTrustResult(
    RecipientCertificateTrustStatus Status,
    RecipientId RecipientId,
    RecipientKeyId KeyId,
    string? FailureReason = null)
{
    public bool IsTrusted => Status == RecipientCertificateTrustStatus.Trusted;
}
