using System.Text;
using System.Text.Json;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Abstractions.Messaging;
using Aegis.Application.Messaging;
using Aegis.Domain.Cryptography;
using Aegis.Domain.Documents;

namespace Aegis.Tests.Application.Messaging;

[TestClass]
public sealed class AttachmentPreparationServiceTests
{
    [TestMethod]
    public async Task PrepareAsync_ProducesEncryptedAegisEnvelopeWithoutPlaintext()
    {
        var plaintext = "sensitive plaintext";
        var service = new AttachmentPreparationService(new FakeSecureDocumentService(CreateSuccess()));

        var result = await service.PrepareAsync(
            new AttachmentPreparationRequest("notes.txt", new DocumentAccessPolicy(false)));

        Assert.IsTrue(result.Succeeded);
        Assert.IsNotNull(result.Attachment);
        Assert.AreEqual("notes.txt.aegis", result.Attachment.FileName);
        Assert.AreEqual(AttachmentPreparationService.SecureAttachmentContentType, result.Attachment.ContentType);
        var json = Encoding.UTF8.GetString(result.Attachment.Content);
        Assert.IsFalse(json.Contains(plaintext, StringComparison.Ordinal));
        using var document = JsonDocument.Parse(json);
        Assert.AreEqual(Convert.ToBase64String([1, 2, 3, 4]), document.RootElement.GetProperty("Ciphertext").GetString());
        Assert.AreEqual("AES-256-GCM", document.RootElement.GetProperty("Algorithm").GetString());
    }

    [TestMethod]
    public async Task PrepareAsync_DoesNotCreateAttachmentWhenDocumentPreparationFails()
    {
        var service = new AttachmentPreparationService(
            new FakeSecureDocumentService(PrepareDocumentResult.SourceNotFound("missing")));

        var result = await service.PrepareAsync(
            new AttachmentPreparationRequest("missing.txt", new DocumentAccessPolicy(false)));

        Assert.AreEqual(AttachmentPreparationStatus.SourceNotFound, result.Status);
        Assert.IsNull(result.Attachment);
    }

    private static PrepareDocumentResult CreateSuccess()
    {
        var accessPolicy = new DocumentAccessPolicy(false);
        var encryptionPolicy = new EncryptionPolicy(
            EncryptedPayloadVersion.Current, AlgorithmName.Aes256Gcm, KeyScope.LocalUser, null, false);
        var descriptor = new SecureDocumentDescriptor(
            new SecureDocumentMetadata(
                new DocumentId("doc-1"), new DocumentName("notes.txt"), DocumentContentType.PlainText, 19,
                DateTimeOffset.UnixEpoch),
            DocumentLifecycleState.Encrypted,
            accessPolicy,
            encryptionPolicy);
        var payload = new EncryptedDocumentPayload(
            [1, 2, 3, 4], [5, 6, 7], [8, 9], new KeyId("key-1"),
            EncryptedPayloadVersion.Current, AlgorithmName.Aes256Gcm);
        return PrepareDocumentResult.Success(descriptor, payload);
    }

    private sealed class FakeSecureDocumentService(PrepareDocumentResult result) : ISecureDocumentService
    {
        public Task<PrepareDocumentResult> PrepareAsync(PrepareDocumentRequest request, CancellationToken cancellationToken = default) =>
            Task.FromResult(result);

        public Task<OpenSecureDocumentResult> OpenAsync(OpenSecureDocumentRequest request, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task<OpenSecureDocumentResult> OpenForViewingAsync(OpenSecureDocumentRequest request, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }
}
