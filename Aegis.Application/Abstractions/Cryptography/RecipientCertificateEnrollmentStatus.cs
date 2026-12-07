namespace Aegis.Application.Abstractions.Cryptography;

public enum RecipientCertificateEnrollmentStatus
{
    Succeeded,
    AccessDenied,
    CertificateNotFound,
    InvalidCertificate,
    ConflictingEnrollment,
    Revoked,
    PersistenceUnavailable
}
