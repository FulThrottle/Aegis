using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Cryptography;
using Aegis.Domain.Messaging;
using Aegis.Infrastructure.Cryptography.Recipients;

namespace Aegis.Tests.Infrastructure.Cryptography;

[TestClass]
public sealed class RsaOaepRecipientKeyEnvelopeServiceTests
{
    [TestMethod]
    public async Task WrapThenUnwrap_RoundTripsAes256Key()
    {
        using var provider = new TestCertificateProvider();
        var trust = CreateTrust(provider.KeyId);
        var service = new RsaOaepRecipientKeyEnvelopeService(provider, trust);
        var key = RandomNumberGenerator.GetBytes(32);
        var request = CreateRequest(provider.KeyId, key);

        var wrapped = await service.WrapAsync(request);
        var unwrapped = await service.UnwrapAsync(
            new UnwrapRecipientKeyRequest(request.RecipientId, wrapped.Envelope!));

        Assert.IsTrue(wrapped.Succeeded);
        Assert.IsTrue(unwrapped.Succeeded);
        CollectionAssert.AreEqual(key, unwrapped.UnwrappedKeyMaterial);
        CollectionAssert.AreNotEqual(key, wrapped.Envelope!.WrappedKeyMaterial);
    }

    [TestMethod]
    public async Task Unwrap_RejectsRecipientSubstitutionBeforePrivateKeyUse()
    {
        using var provider = new TestCertificateProvider();
        var service = new RsaOaepRecipientKeyEnvelopeService(provider, CreateTrust(provider.KeyId));
        var wrapped = await service.WrapAsync(CreateRequest(provider.KeyId, new byte[32]));

        var result = await service.UnwrapAsync(new UnwrapRecipientKeyRequest(
            new RecipientId("@mallory:cryptor.zt"), wrapped.Envelope!));

        Assert.AreEqual(RecipientKeyEnvelopeStatus.InvalidEnvelope, result.Status);
        Assert.AreEqual(0, provider.PrivateCertificateRequests);
    }

    [TestMethod]
    public async Task Unwrap_RejectsTamperedCiphertext()
    {
        using var provider = new TestCertificateProvider();
        var service = new RsaOaepRecipientKeyEnvelopeService(provider, CreateTrust(provider.KeyId));
        var wrapped = await service.WrapAsync(CreateRequest(provider.KeyId, new byte[32]));
        var bytes = wrapped.Envelope!.WrappedKeyMaterial;
        bytes[0] ^= 1;
        var tampered = new RecipientKeyEnvelope(wrapped.Envelope.RecipientId, wrapped.Envelope.RecipientKeyId,
            wrapped.Envelope.DocumentKeyId, wrapped.Envelope.WrappingAlgorithm, bytes);

        var result = await service.UnwrapAsync(
            new UnwrapRecipientKeyRequest(wrapped.Envelope.RecipientId, tampered));

        Assert.AreEqual(RecipientKeyEnvelopeStatus.AuthenticationFailed, result.Status);
        Assert.IsNull(result.UnwrappedKeyMaterial);
    }

    [TestMethod]
    public async Task Wrap_FailsClosedWhenCertificateIsMissing()
    {
        var keyId = new RecipientKeyId("missing");
        var service = new RsaOaepRecipientKeyEnvelopeService(new MissingCertificateProvider(), CreateTrust(keyId));
        var result = await service.WrapAsync(CreateRequest(keyId, new byte[32]));
        Assert.AreEqual(RecipientKeyEnvelopeStatus.RecipientKeyNotFound, result.Status);
    }

    [TestMethod]
    public async Task Wrap_DoesNotReadCertificateWhenRecipientKeyIsRevoked()
    {
        using var provider = new TestCertificateProvider();
        var trust = CreateTrust(provider.KeyId);
        trust.Revoke(new RecipientId("@alice:cryptor.zt"), provider.KeyId);
        var service = new RsaOaepRecipientKeyEnvelopeService(provider, trust);

        var result = await service.WrapAsync(CreateRequest(provider.KeyId, new byte[32]));

        Assert.AreEqual(RecipientKeyEnvelopeStatus.RecipientKeyRevoked, result.Status);
        Assert.AreEqual(0, provider.PublicCertificateRequests);
    }

    private static WrapKeyForRecipientRequest CreateRequest(RecipientKeyId keyId, byte[] key) =>
        new(new RecipientId("@alice:cryptor.zt"), keyId, new KeyId("document-key-1"), key);

    private static InMemoryRecipientCertificateTrustStore CreateTrust(RecipientKeyId keyId)
    {
        var trust = new InMemoryRecipientCertificateTrustStore();
        trust.Enroll(new RecipientId("@alice:cryptor.zt"), keyId);
        return trust;
    }

    private sealed class TestCertificateProvider : IRecipientCertificateProvider, IDisposable
    {
        private readonly byte[] _pfx;

        public TestCertificateProvider()
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=Aegis Test Recipient", rsa, HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
            KeyId = new RecipientKeyId(certificate.Thumbprint);
            _pfx = certificate.Export(X509ContentType.Pfx);
        }

        public RecipientKeyId KeyId { get; }
        public int PrivateCertificateRequests { get; private set; }
        public int PublicCertificateRequests { get; private set; }

        public X509Certificate2? FindPublicCertificate(RecipientKeyId keyId)
        {
            PublicCertificateRequests++;
            return keyId == KeyId ? new X509Certificate2(_pfx) : null;
        }

        public X509Certificate2? FindPrivateCertificate(RecipientKeyId keyId)
        {
            PrivateCertificateRequests++;
            return keyId == KeyId ? new X509Certificate2(_pfx) : null;
        }

        public void Dispose() => CryptographicOperations.ZeroMemory(_pfx);
    }

    private sealed class MissingCertificateProvider : IRecipientCertificateProvider
    {
        public X509Certificate2? FindPublicCertificate(RecipientKeyId keyId) => null;
        public X509Certificate2? FindPrivateCertificate(RecipientKeyId keyId) => null;
    }
}
