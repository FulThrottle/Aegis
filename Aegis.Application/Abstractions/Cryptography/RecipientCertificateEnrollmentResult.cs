namespace Aegis.Application.Abstractions.Cryptography;

public sealed record RecipientCertificateEnrollmentResult(
    RecipientCertificateEnrollmentStatus Status,
    string? CanonicalFingerprint = null,
    string? CertificateSubject = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == RecipientCertificateEnrollmentStatus.Succeeded;
}
