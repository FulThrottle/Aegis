namespace Aegis.Application.Abstractions.Messaging;

public enum LocalRecipientProfileStatus
{
    Succeeded,
    NotConfigured,
    AccessDenied,
    CertificateNotFound,
    InvalidCertificate,
    PersistenceUnavailable
}
