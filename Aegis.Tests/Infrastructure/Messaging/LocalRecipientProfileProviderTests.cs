using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.Messaging;
using Aegis.Domain.Messaging;
using Aegis.Infrastructure.Cryptography.Recipients;
using Aegis.Infrastructure.Messaging;

namespace Aegis.Tests.Infrastructure.Messaging;

[TestClass]
public sealed class LocalRecipientProfileProviderTests
{
    [TestMethod]
    public async Task ConfigureAsync_RequiresWindowsHelloBeforePrivateCertificateAccess()
    {
        using var folder = new TemporaryFolder();
        using var certificates = new TestCertificateProvider();
        var provider = new LocalRecipientProfileProvider(Path.Combine(folder.Path, "profile.dat"),
            new FakeGate(ProtectedActionResult.DeniedTerminateRequired(AuthenticationStatus.Cancelled)), certificates);

        var result = await provider.ConfigureAsync(new RecipientId("@alice:cryptor.zt"), certificates.KeyId);

        Assert.AreEqual(LocalRecipientProfileStatus.AccessDenied, result.Status);
        Assert.AreEqual(0, certificates.PrivateRequests);
        Assert.AreEqual(LocalRecipientProfileStatus.NotConfigured, (await provider.GetAsync()).Status);
    }

    [TestMethod]
    public async Task ConfigureAsync_PersistsDpapiProtectedProfileAcrossInstances()
    {
        using var folder = new TemporaryFolder();
        using var certificates = new TestCertificateProvider();
        var path = Path.Combine(folder.Path, "profile.dat");
        var recipient = new RecipientId("@alice:cryptor.zt");
        var provider = new LocalRecipientProfileProvider(path, new FakeGate(ProtectedActionResult.Allowed()), certificates);

        var configured = await provider.ConfigureAsync(recipient, certificates.KeyId);
        var reloaded = new LocalRecipientProfileProvider(path, new FakeGate(ProtectedActionResult.Allowed()), certificates);
        var result = await reloaded.GetAsync();

        Assert.IsTrue(configured.Succeeded);
        Assert.IsTrue(result.Succeeded);
        Assert.AreEqual(recipient, result.Profile!.RecipientId);
        Assert.IsFalse(System.Text.Encoding.UTF8.GetString(File.ReadAllBytes(path)).Contains(recipient.Value, StringComparison.Ordinal));
    }

    private sealed class FakeGate(ProtectedActionResult result) : IProtectedActionGate
    {
        public Task<ProtectedActionResult> AuthenticateForProtectedActionAsync(ProtectedActionRequest request, CancellationToken cancellationToken = default) => Task.FromResult(result);
    }

    private sealed class TestCertificateProvider : IRecipientCertificateProvider, IDisposable
    {
        private readonly byte[] _pfx;
        public TestCertificateProvider()
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=Local Aegis Recipient", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
            KeyId = new RecipientKeyId(certificate.Thumbprint);
            _pfx = certificate.Export(X509ContentType.Pfx);
        }
        public RecipientKeyId KeyId { get; }
        public int PrivateRequests { get; private set; }
        public X509Certificate2? FindPrivateCertificate(RecipientKeyId keyId)
        { PrivateRequests++; return keyId == KeyId ? new X509Certificate2(_pfx) : null; }
        public X509Certificate2? FindPublicCertificate(RecipientKeyId keyId) => null;
        public void Dispose() => CryptographicOperations.ZeroMemory(_pfx);
    }

    private sealed class TemporaryFolder : IDisposable
    {
        public TemporaryFolder() { Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "Aegis.Tests", Guid.NewGuid().ToString("N")); Directory.CreateDirectory(Path); }
        public string Path { get; }
        public void Dispose() => Directory.Delete(Path, true);
    }
}
