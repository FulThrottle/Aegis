using System.Security.Cryptography;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;
using Aegis.Infrastructure.SecureFiles;

namespace Aegis.Tests.Infrastructure.SecureFiles;

[TestClass]
public sealed class RsaOaepKmsDataKeyWrapperTests
{
    [TestMethod]
    public async Task WrapAsync_UsesRegistrationPublicKeyAndOaepSha256()
    {
        using var rsa = RSA.Create(2048);
        var registration = new PendingDocumentRegistration("registration",
            new SecurePackageDescriptor(new DocumentId("document"), new GrantReference("grant"),
                new PolicyDigest("policy"), new RegistrationContextDigest("context")),
            DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddMinutes(5), "key-1", "RSA-OAEP-256",
            Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo()));
        var key = RandomNumberGenerator.GetBytes(32);

        var wrapped = await new RsaOaepKmsDataKeyWrapper().WrapAsync(key, registration);

        Assert.AreEqual("key-1", wrapped.WrappingKeyId);
        CollectionAssert.AreEqual(key, rsa.Decrypt(wrapped.Content, RSAEncryptionPadding.OaepSHA256));
    }
}
