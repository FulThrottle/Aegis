using System.Security.Cryptography;
using System.Text;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;
using Aegis.Infrastructure.SecureFiles;

namespace Aegis.Tests.Infrastructure.SecureFiles;

[TestClass]
public sealed class V3SecurePackageOpenerTests
{
    private const string ZeroDigest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    [TestMethod]
    public async Task OpenAsync_AuthenticatedTxt_ReturnsMemoryOnlyPreview()
    {
        var (package, key) = CreatePackage("confidential text");
        using var release = new ReleaseMaterial("release-1", DateTimeOffset.UtcNow.AddMinutes(1), key);
        var opener = new V3SecurePackageOpener(new SecurePackageV3Codec(), new InnerDocumentPayloadCodec(), new TestKeys(key));

        var result = await opener.OpenAsync(package, release);

        Assert.IsTrue(result.Succeeded);
        Assert.IsInstanceOfType<ZeroingReadOnlyMemoryStream>(result.PreviewSession!.ContentStream);
        using var reader = new StreamReader(result.PreviewSession.ContentStream, Encoding.UTF8, leaveOpen: true);
        Assert.AreEqual("confidential text", await reader.ReadToEndAsync());
        await result.PreviewSession.DisposeAsync();
    }

    [TestMethod]
    public async Task OpenAsync_TamperedCiphertext_DoesNotExposePreview()
    {
        var (package, key) = CreatePackage("confidential text");
        var bytes = package.Content;
        bytes[^17] ^= 1;
        using var release = new ReleaseMaterial("release-1", DateTimeOffset.UtcNow.AddMinutes(1), key);
        var opener = new V3SecurePackageOpener(new SecurePackageV3Codec(), new InnerDocumentPayloadCodec(), new TestKeys(key));

        var result = await opener.OpenAsync(new ProtectedPackage(bytes), release);

        Assert.IsFalse(result.Succeeded);
        Assert.IsNull(result.PreviewSession);
    }

    [TestMethod]
    public void Dispose_ZeroesOwnedPreviewBuffer()
    {
        var bytes = Encoding.UTF8.GetBytes("plaintext");
        var stream = new ZeroingReadOnlyMemoryStream(bytes);

        stream.Dispose();

        CollectionAssert.AreEqual(new byte[bytes.Length], bytes);
    }

    private sealed class TestKeys(byte[] key) : IRecipientPrivateKeyProvider
    {
        public Task<PublicRecipientKey> GetOrCreatePublicKeyAsync(string accountId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<byte[]> UnwrapAsync(ReleaseMaterial release, SecurePackageDescriptor document, CancellationToken cancellationToken = default) => Task.FromResult(key.ToArray());
    }

    private static (ProtectedPackage Package, byte[] Key) CreatePackage(string text)
    {
        var packageCodec = new SecurePackageV3Codec();
        var inner = new InnerDocumentPayloadCodec().Write(new InnerDocumentPayload(
            new DocumentName("notes.txt"),
            DocumentContentType.PlainText,
            Encoding.UTF8.GetBytes(text)));
        var header = new SecurePackageV3Header(
            new DocumentId("document-1"),
            new GrantReference("grant-1"),
            new PolicyDigest(ZeroDigest),
            new RegistrationContextDigest(ZeroDigest),
            inner.Length,
            new DateTimeOffset(2026, 7, 19, 12, 0, 0, TimeSpan.Zero));
        var context = packageCodec.CreateEncryptionContext(header, inner.Length);
        var key = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(SecurePackageV3Codec.NonceLength);
        var ciphertext = new byte[inner.Length];
        var tag = new byte[SecurePackageV3Codec.TagLength];
        using (var aes = new AesGcm(key, SecurePackageV3Codec.TagLength))
        {
            aes.Encrypt(nonce, inner, ciphertext, tag, context.Aad);
        }

        CryptographicOperations.ZeroMemory(inner);
        return (packageCodec.Write(context, nonce, ciphertext, tag), key);
    }
}
