using Aegis.Domain.Messaging;

namespace Aegis.Application.Abstractions.Cryptography;

public interface IRecipientCertificateTrustStore
{
    RecipientCertificateTrustResult Evaluate(RecipientId recipientId, RecipientKeyId keyId);
    RecipientCertificateTrustResult Enroll(RecipientId recipientId, RecipientKeyId keyId);
    RecipientCertificateTrustResult Revoke(RecipientId recipientId, RecipientKeyId keyId);
}
