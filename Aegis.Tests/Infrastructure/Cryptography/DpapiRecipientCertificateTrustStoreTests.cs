using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Messaging;
using Aegis.Infrastructure.Cryptography.Recipients;

namespace Aegis.Tests.Infrastructure.Cryptography;

[TestClass]
public sealed class DpapiRecipientCertificateTrustStoreTests
{
    [TestMethod]
    public void Enrollment_PersistsAcrossInstancesWithoutPlaintextIdentifiers()
    {
        using var folder = new TemporaryFolder();
        var path = Path.Combine(folder.Path, "trust.dat");
        var recipient = new RecipientId("@alice:cryptor.zt");
        var key = new RecipientKeyId("ABCDEF123456");
        var first = new DpapiRecipientCertificateTrustStore(path);

        Assert.IsTrue(first.Enroll(recipient, key).IsTrusted);

        var diskContent = File.ReadAllBytes(path);
        var diskText = System.Text.Encoding.UTF8.GetString(diskContent);
        Assert.IsFalse(diskText.Contains(recipient.Value, StringComparison.Ordinal));
        Assert.IsFalse(diskText.Contains(key.Value, StringComparison.Ordinal));
        var reloaded = new DpapiRecipientCertificateTrustStore(path);
        Assert.IsTrue(reloaded.Evaluate(recipient, key).IsTrusted);
    }

    [TestMethod]
    public void Revocation_PersistsAcrossInstances()
    {
        using var folder = new TemporaryFolder();
        var path = Path.Combine(folder.Path, "trust.dat");
        var recipient = new RecipientId("@alice:cryptor.zt");
        var key = new RecipientKeyId("ABCDEF123456");
        var store = new DpapiRecipientCertificateTrustStore(path);
        store.Enroll(recipient, key);
        store.Revoke(recipient, key);

        var reloaded = new DpapiRecipientCertificateTrustStore(path);
        Assert.AreEqual(RecipientCertificateTrustStatus.Revoked, reloaded.Evaluate(recipient, key).Status);
    }

    [TestMethod]
    public void CorruptedStore_FailsClosedAndDoesNotOverwriteEvidence()
    {
        using var folder = new TemporaryFolder();
        var path = Path.Combine(folder.Path, "trust.dat");
        File.WriteAllBytes(path, [1, 2, 3, 4]);
        var original = File.ReadAllBytes(path);
        var store = new DpapiRecipientCertificateTrustStore(path);
        var recipient = new RecipientId("@alice:cryptor.zt");
        var key = new RecipientKeyId("ABCDEF123456");

        Assert.AreEqual(RecipientCertificateTrustStatus.PersistenceUnavailable, store.Evaluate(recipient, key).Status);
        Assert.AreEqual(RecipientCertificateTrustStatus.PersistenceUnavailable, store.Enroll(recipient, key).Status);
        CollectionAssert.AreEqual(original, File.ReadAllBytes(path));
    }

    private sealed class TemporaryFolder : IDisposable
    {
        public TemporaryFolder()
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "Aegis.Tests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Path);
        }

        public string Path { get; }
        public void Dispose() => Directory.Delete(Path, recursive: true);
    }
}
