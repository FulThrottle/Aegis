namespace Aegis.Application.Abstractions.Cryptography;

public enum RecipientCertificateTrustStatus
{
    Trusted,
    NotEnrolled,
    Revoked,
    ConflictingEnrollment,
    PersistenceUnavailable
}
