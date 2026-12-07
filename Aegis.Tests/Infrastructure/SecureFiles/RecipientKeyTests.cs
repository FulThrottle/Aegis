using System.Security.Cryptography;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;
using Aegis.Infrastructure.SecureFiles;

namespace Aegis.Tests.Infrastructure.SecureFiles;

[TestClass]
public sealed class RecipientKeyTests
{
    private const string Digest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private static SecurePackageDescriptor Descriptor(string id = "document") => new(new DocumentId(id), new GrantReference("grant"), new PolicyDigest(Digest), new RegistrationContextDigest(Digest));
    [TestMethod]
    public async Task RecipientPrivateKeyPersistsProtectedAndUnwrapBindsDocumentAndAccount()
    {
        var root = Path.Combine(Path.GetTempPath(), "AegisRecipientTests", Guid.NewGuid().ToString("N"));
        string? account = "@recipient:aegis.localhost";
        try
        {
            var store = new LocalRecipientKeyStore(root, () => account);
            var key = await store.GetOrCreatePublicKeyAsync(account);
            var reopened = new LocalRecipientKeyStore(root, () => account);
            Assert.AreEqual(key.KeyId, (await reopened.GetOrCreatePublicKeyAsync(account)).KeyId);
            var descriptor = Descriptor();
            var registration = new PendingDocumentRegistration("registration", descriptor, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(5), key.KeyId, key.Algorithm, key.PublicKey);
            var dek = RandomNumberGenerator.GetBytes(32);
            var wrapped = await new RsaOaepRecipientDataKeyWrapper().WrapAsync(dek, registration);
            Assert.HasCount(384, wrapped.Content);
            using var release = new ReleaseMaterial("release", DateTimeOffset.UtcNow.AddMinutes(1), wrapped.Content, key.KeyId, key.Algorithm);
            CollectionAssert.AreEqual(dek, await reopened.UnwrapAsync(release, descriptor));
            await Assert.ThrowsExactlyAsync<CryptographicException>(() => reopened.UnwrapAsync(release, Descriptor("other-document")));
            account = "@other:aegis.localhost";
            await reopened.GetOrCreatePublicKeyAsync(account);
            await Assert.ThrowsExactlyAsync<CryptographicException>(() => reopened.UnwrapAsync(release, descriptor));
            using var legacy = new ReleaseMaterial("release", DateTimeOffset.UtcNow.AddMinutes(1), dek);
            await Assert.ThrowsExactlyAsync<CryptographicException>(() => reopened.UnwrapAsync(legacy, descriptor));
        }
        finally { if (Directory.Exists(root)) Directory.Delete(root, true); }
    }
    [TestMethod]
    public async Task PinnedDirectoryRejectsKeyReplacementAndCorruption()
    {
        var root = Path.Combine(Path.GetTempPath(), "AegisPinTests", Guid.NewGuid().ToString("N"));
        try
        {
            PendingDocumentRegistration Make(RSA rsa)
            {
                var key = rsa.ExportSubjectPublicKeyInfo();
                return new("registration", Descriptor(), DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(5), LocalRecipientKeyStore.Fingerprint(key), LocalRecipientKeyStore.Algorithm, Convert.ToBase64String(key));
            }
            using var first = RSA.Create(2048); using var replacement = RSA.Create(2048);
            var trust = new PinnedRecipientKeyTrust(root);
            Assert.IsTrue(await trust.VerifyAsync("recipient", Make(first), default));
            Assert.IsTrue(await new PinnedRecipientKeyTrust(root).VerifyAsync("recipient", Make(first), default));
            Assert.IsFalse(await trust.VerifyAsync("recipient", Make(replacement), default));
            await File.WriteAllBytesAsync(Directory.GetFiles(root, "*.pin").Single(), [1,2,3]);
            Assert.IsFalse(await trust.VerifyAsync("recipient", Make(first), default));
        }
        finally { if (Directory.Exists(root)) Directory.Delete(root, true); }
    }
}
