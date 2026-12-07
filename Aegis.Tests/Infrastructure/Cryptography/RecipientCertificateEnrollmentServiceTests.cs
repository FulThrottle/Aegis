using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Messaging;
using Aegis.Infrastructure.Cryptography.Recipients;

namespace Aegis.Tests.Infrastructure.Cryptography;

[TestClass]
public sealed class RecipientCertificateEnrollmentServiceTests
{
    [TestMethod]
    public async Task EnrollAsync_AuthenticatesThenPinsValidatedCertificate()
    {
        using var provider = new TestCertificateProvider(2048);
        var trust = new InMemoryRecipientCertificateTrustStore();
        var gate = new FakeGate(ProtectedActionResult.Allowed());
        var service = new RecipientCertificateEnrollmentService(gate, provider, trust);
        var recipient = new RecipientId("@alice:cryptor.zt");

        var result = await service.EnrollAsync(new(recipient, provider.KeyId));

        Assert.IsTrue(result.Succeeded);
        Assert.AreEqual(1, gate.CallCount);
        Assert.IsTrue(result.CanonicalFingerprint!.Contains(':', StringComparison.Ordinal));
        Assert.IsTrue(trust.Evaluate(recipient, provider.KeyId).IsTrusted);
    }

    [TestMethod]
    public async Task EnrollAsync_DeniedGateDoesNotAccessCertificateOrTrustStore()
    {
        using var provider = new TestCertificateProvider(2048);
        var trust = new InMemoryRecipientCertificateTrustStore();
        var service = new RecipientCertificateEnrollmentService(
            new FakeGate(ProtectedActionResult.DeniedTerminateRequired(AuthenticationStatus.Cancelled)), provider, trust);
        var recipient = new RecipientId("@alice:cryptor.zt");

        var result = await service.EnrollAsync(new(recipient, provider.KeyId));

        Assert.AreEqual(RecipientCertificateEnrollmentStatus.AccessDenied, result.Status);
        Assert.AreEqual(0, provider.PublicCertificateRequests);
        Assert.AreEqual(RecipientCertificateTrustStatus.NotEnrolled, trust.Evaluate(recipient, provider.KeyId).Status);
    }

    [TestMethod]
    public async Task EnrollAsync_RejectsWeakRsaCertificate()
    {
        using var provider = new TestCertificateProvider(1024);
        var trust = new InMemoryRecipientCertificateTrustStore();
        var service = new RecipientCertificateEnrollmentService(
            new FakeGate(ProtectedActionResult.Allowed()), provider, trust);

        var result = await service.EnrollAsync(new(new RecipientId("@alice:cryptor.zt"), provider.KeyId));

        Assert.AreEqual(RecipientCertificateEnrollmentStatus.InvalidCertificate, result.Status);
    }

    private sealed class FakeGate(ProtectedActionResult result) : IProtectedActionGate
    {
        public int CallCount { get; private set; }
        public Task<ProtectedActionResult> AuthenticateForProtectedActionAsync(
            ProtectedActionRequest request, CancellationToken cancellationToken = default)
        {
            CallCount++;
            return Task.FromResult(result);
        }
    }

    private sealed class TestCertificateProvider : IRecipientCertificateProvider, IDisposable
    {
        private readonly byte[] _pfx;

        public TestCertificateProvider(int keySize)
        {
            using var rsa = RSA.Create(keySize);
            var request = new CertificateRequest("CN=Aegis Enrollment Test", rsa, HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
            KeyId = new RecipientKeyId(certificate.Thumbprint);
            _pfx = certificate.Export(X509ContentType.Pfx);
        }

        public RecipientKeyId KeyId { get; }
        public int PublicCertificateRequests { get; private set; }

        public X509Certificate2? FindPublicCertificate(RecipientKeyId keyId)
        {
            PublicCertificateRequests++;
            return keyId == KeyId ? new X509Certificate2(_pfx) : null;
        }

        public X509Certificate2? FindPrivateCertificate(RecipientKeyId keyId) => null;
        public void Dispose() => CryptographicOperations.ZeroMemory(_pfx);
    }
}
