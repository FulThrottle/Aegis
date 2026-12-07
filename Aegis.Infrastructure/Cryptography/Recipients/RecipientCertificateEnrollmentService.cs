using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.Cryptography;

namespace Aegis.Infrastructure.Cryptography.Recipients;

public sealed class RecipientCertificateEnrollmentService : IRecipientCertificateEnrollmentService
{
    private readonly IProtectedActionGate _protectedActionGate;
    private readonly IRecipientCertificateProvider _certificateProvider;
    private readonly IRecipientCertificateTrustStore _trustStore;

    public RecipientCertificateEnrollmentService(
        IProtectedActionGate protectedActionGate,
        IRecipientCertificateProvider certificateProvider,
        IRecipientCertificateTrustStore trustStore)
    {
        _protectedActionGate = protectedActionGate;
        _certificateProvider = certificateProvider;
        _trustStore = trustStore;
    }

    public async Task<RecipientCertificateEnrollmentResult> EnrollAsync(
        RecipientCertificateEnrollmentRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var gate = await _protectedActionGate.AuthenticateForProtectedActionAsync(
            new ProtectedActionRequest("Authenticate before trusting a recipient certificate."), cancellationToken);
        if (!gate.Succeeded)
            return new(RecipientCertificateEnrollmentStatus.AccessDenied,
                FailureReason: gate.FailureReason ?? "Recipient certificate enrollment was denied.");

        var inspection = Inspect(request);
        if (!inspection.Succeeded) return inspection;

        var actualThumbprint = Normalize(request.CertificateThumbprint.Value);
        var trust = _trustStore.Enroll(request.RecipientId, new(actualThumbprint));
        var status = trust.Status switch
        {
            RecipientCertificateTrustStatus.Trusted => RecipientCertificateEnrollmentStatus.Succeeded,
            RecipientCertificateTrustStatus.ConflictingEnrollment => RecipientCertificateEnrollmentStatus.ConflictingEnrollment,
            RecipientCertificateTrustStatus.Revoked => RecipientCertificateEnrollmentStatus.Revoked,
            _ => RecipientCertificateEnrollmentStatus.PersistenceUnavailable
        };
        return inspection with { Status = status, FailureReason = trust.FailureReason };
    }

    public Task<RecipientCertificateEnrollmentResult> InspectAsync(
        RecipientCertificateEnrollmentRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(Inspect(request));
    }

    private RecipientCertificateEnrollmentResult Inspect(RecipientCertificateEnrollmentRequest request)
    {
        using var certificate = _certificateProvider.FindPublicCertificate(request.CertificateThumbprint);
        if (certificate is null)
            return new(RecipientCertificateEnrollmentStatus.CertificateNotFound,
                FailureReason: "A currently valid certificate with this thumbprint was not found.");

        using var rsa = certificate.GetRSAPublicKey();
        if (rsa is null || rsa.KeySize < 2048)
            return new(RecipientCertificateEnrollmentStatus.InvalidCertificate,
                FailureReason: "Recipient certificate must contain an RSA key of at least 2048 bits.");

        var actualThumbprint = Normalize(certificate.Thumbprint);
        if (!string.Equals(actualThumbprint, Normalize(request.CertificateThumbprint.Value), StringComparison.Ordinal))
            return new(RecipientCertificateEnrollmentStatus.InvalidCertificate,
                FailureReason: "Certificate thumbprint does not match the requested key identifier.");

        return new(RecipientCertificateEnrollmentStatus.Succeeded,
            CanonicalFingerprint: FormatFingerprint(actualThumbprint),
            CertificateSubject: certificate.Subject);
    }

    private static string Normalize(string value) =>
        new string(value.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();

    private static string FormatFingerprint(string thumbprint) =>
        string.Join(':', Enumerable.Range(0, thumbprint.Length / 2).Select(i => thumbprint.Substring(i * 2, 2)));
}
