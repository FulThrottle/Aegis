using Aegis.Application.Abstractions.Cryptography;
using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Abstractions.Messaging;
using Aegis.Application.Messaging;
using Aegis.Domain.Cryptography;
using Aegis.Domain.Documents;
using Aegis.Domain.Messaging;

namespace Aegis.Tests.Application.Messaging;

[TestClass]
public sealed class MultiRecipientAttachmentPreparationServiceTests
{
    [TestMethod]
    public async Task PrepareAsync_RequiresAtLeastOneRecipientBeforeDocumentPreparation()
    {
        var documents = new FakeDocumentService();
        var service = CreateService(documents, new FakeWrapper());
        var result = await service.PrepareAsync(new("notes.txt", new DocumentAccessPolicy(), []));
        Assert.AreEqual(AttachmentPreparationStatus.InvalidPayload, result.Status);
        Assert.AreEqual(0, documents.CallCount);
    }

    [TestMethod]
    public async Task PrepareAsync_FailsWholePackageWhenAnyRecipientWrapFails()
    {
        var wrapper = new FakeWrapper(failRecipient: "@bob:cryptor.zt");
        var service = CreateService(new FakeDocumentService(), wrapper);
        var recipients = new[]
        {
            new RecipientAttachmentTarget(new RecipientId("@alice:cryptor.zt"), new RecipientKeyId("cert-a")),
            new RecipientAttachmentTarget(new RecipientId("@bob:cryptor.zt"), new RecipientKeyId("cert-b"))
        };

        var result = await service.PrepareAsync(new("notes.txt", new DocumentAccessPolicy(), recipients));

        Assert.IsFalse(result.Succeeded);
        Assert.IsNull(result.Attachment);
        Assert.AreEqual(2, wrapper.CallCount);
    }

    private static MultiRecipientAttachmentPreparationService CreateService(
        FakeDocumentService documents, FakeWrapper wrapper) =>
        new(documents, new FakeKeyManagementService(), wrapper, new JsonAttachmentEnvelopeCodec());

    private sealed class FakeDocumentService : ISecureDocumentService
    {
        public int CallCount { get; private set; }
        public Task<PrepareDocumentResult> PrepareAsync(PrepareDocumentRequest request, CancellationToken cancellationToken = default)
        {
            CallCount++;
            var policy = new EncryptionPolicy(EncryptedPayloadVersion.Current, AlgorithmName.Aes256Gcm, KeyScope.LocalUser);
            var descriptor = new SecureDocumentDescriptor(
                new SecureDocumentMetadata(new DocumentId("doc"), new DocumentName("notes.txt"), DocumentContentType.PlainText, 4, DateTimeOffset.UnixEpoch),
                DocumentLifecycleState.Encrypted, request.AccessPolicy, policy);
            var payload = new EncryptedDocumentPayload([1, 2, 3, 4], new byte[12], new byte[16],
                new KeyId("document-key"), EncryptedPayloadVersion.Current, AlgorithmName.Aes256Gcm);
            return Task.FromResult(PrepareDocumentResult.Success(descriptor, payload));
        }
        public Task<OpenSecureDocumentResult> OpenAsync(OpenSecureDocumentRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<OpenSecureDocumentResult> OpenForViewingAsync(OpenSecureDocumentRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class FakeKeyManagementService : IKeyManagementService
    {
        public Task<KeyManagementResult> GetActiveKeyAsync(KeyScope scope, CancellationToken cancellationToken = default) =>
            Task.FromResult(KeyManagementResult.Success(new KeyHandle(new KeyId("document-key"), scope,
                AlgorithmName.Aes256Gcm, KeyLifecycleState.Active, new byte[32])));
        public Task<KeyManagementResult> CreateKeyAsync(CreateKeyRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<KeyManagementResult> RotateKeyAsync(KeyScope scope, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class FakeWrapper(string? failRecipient = null) : IRecipientKeyEnvelopeService
    {
        public int CallCount { get; private set; }
        public Task<RecipientKeyEnvelopeResult> WrapAsync(WrapKeyForRecipientRequest request, CancellationToken cancellationToken = default)
        {
            CallCount++;
            return Task.FromResult(request.RecipientId.Value == failRecipient
                ? RecipientKeyEnvelopeResult.Failure(RecipientKeyEnvelopeStatus.RecipientKeyNotTrusted, "not trusted")
                : RecipientKeyEnvelopeResult.Wrapped(new RecipientKeyEnvelope(request.RecipientId, request.RecipientKeyId,
                    request.DocumentKeyId, new AlgorithmName("RSA-OAEP-256"), [1, 2, 3])));
        }
        public Task<RecipientKeyEnvelopeResult> UnwrapAsync(UnwrapRecipientKeyRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
}
