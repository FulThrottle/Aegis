namespace Aegis.Application.Abstractions.Cryptography;

public interface IRecipientCertificateEnrollmentService
{
    Task<RecipientCertificateEnrollmentResult> InspectAsync(
        RecipientCertificateEnrollmentRequest request,
        CancellationToken cancellationToken = default);

    Task<RecipientCertificateEnrollmentResult> EnrollAsync(
        RecipientCertificateEnrollmentRequest request,
        CancellationToken cancellationToken = default);
}
