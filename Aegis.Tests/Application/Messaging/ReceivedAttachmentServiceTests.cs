using System.Text;
using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Abstractions.Messaging;
using Aegis.Application.Messaging;
using Aegis.Domain.Cryptography;
using Aegis.Domain.Documents;
using Aegis.Domain.Messaging;

namespace Aegis.Tests.Application.Messaging;

[TestClass]
public sealed class ReceivedAttachmentServiceTests
{
    [TestMethod]
    public async Task OpenAsync_GateDenialDoesNotUnwrapOrDecrypt()
    {
        var wrapper = new FakeWrapper();
        var crypto = new FakeCrypto();
        var service = new ReceivedAttachmentService(new FakeCodec(),
            new FakeGate(ProtectedActionResult.DeniedTerminateRequired(AuthenticationStatus.Cancelled)), wrapper, crypto);

        var result = await service.OpenAsync(CreateRequest());

        Assert.AreEqual(OpenSecureDocumentStatus.AccessDenied, result.Status);
        Assert.AreEqual(0, wrapper.UnwrapCallCount);
        Assert.AreEqual(0, crypto.DecryptCallCount);
    }

    [TestMethod]
    public async Task OpenAsync_ExactRecipientMatchProducesMemoryPreview()
    {
        var wrapper = new FakeWrapper();
        var crypto = new FakeCrypto();
        var service = new ReceivedAttachmentService(new FakeCodec(),
            new FakeGate(ProtectedActionResult.Allowed()), wrapper, crypto);

        var result = await service.OpenAsync(CreateRequest());

        Assert.IsTrue(result.Succeeded);
        Assert.IsNotNull(result.PreviewSession);
        using var reader = new StreamReader(result.PreviewSession.ContentStream, Encoding.UTF8);
        Assert.AreEqual("received secret", await reader.ReadToEndAsync());
        Assert.AreEqual(1, wrapper.UnwrapCallCount);
        Assert.AreEqual(1, crypto.DecryptCallCount);
        await result.PreviewSession.DisposeAsync();
    }

    [TestMethod]
    public async Task OpenAsync_NoMatchingEnvelopeFailsBeforeWindowsHello()
    {
        var gate = new FakeGate(ProtectedActionResult.Allowed());
        var service = new ReceivedAttachmentService(new FakeCodec(recipientId: "@bob:cryptor.zt"),
            gate, new FakeWrapper(), new FakeCrypto());

        var result = await service.OpenAsync(CreateRequest());

        Assert.AreEqual(OpenSecureDocumentStatus.AccessDenied, result.Status);
        Assert.AreEqual(0, gate.CallCount);
    }

    private static OpenReceivedAttachmentRequest CreateRequest() =>
        new([1], new RecipientId("@alice:cryptor.zt"), new RecipientKeyId("cert-a"));

    private sealed class FakeCodec(string recipientId = "@alice:cryptor.zt") : IAttachmentEnvelopeCodec
    {
        public AttachmentEnvelopeDecodeResult Decode(ReadOnlyMemory<byte> content)
        {
            var policy = new DocumentAccessPolicy();
            var descriptor = new SecureDocumentDescriptor(
                new SecureDocumentMetadata(new DocumentId("doc-1"), new DocumentName("notes.txt"),
                    DocumentContentType.PlainText, 4, DateTimeOffset.UnixEpoch),
                DocumentLifecycleState.Encrypted, policy,
                new EncryptionPolicy(EncryptedPayloadVersion.Current, AlgorithmName.Aes256Gcm, KeyScope.LocalUser));
            var payload = new EncryptedDocumentPayload([1, 2, 3, 4], new byte[12], new byte[16],
                new KeyId("document-key"), EncryptedPayloadVersion.Current, AlgorithmName.Aes256Gcm);
            var envelope = new RecipientKeyEnvelope(new RecipientId(recipientId), new RecipientKeyId("cert-a"),
                payload.KeyId, new AlgorithmName("RSA-OAEP-256"), [9]);
            return AttachmentEnvelopeDecodeResult.Success(descriptor, payload, [envelope]);
        }
        public PreparedAttachment Encode(SecureDocumentDescriptor descriptor, EncryptedDocumentPayload payload) => throw new NotSupportedException();
        public PreparedAttachment EncodeForRecipients(SecureDocumentDescriptor descriptor, EncryptedDocumentPayload payload, IReadOnlyCollection<RecipientKeyEnvelope> recipientKeyEnvelopes) => throw new NotSupportedException();
    }

    private sealed class FakeGate(ProtectedActionResult result) : IProtectedActionGate
    {
        public int CallCount { get; private set; }
        public Task<ProtectedActionResult> AuthenticateForProtectedActionAsync(ProtectedActionRequest request, CancellationToken cancellationToken = default)
        { CallCount++; return Task.FromResult(result); }
    }

    private sealed class FakeWrapper : IRecipientKeyEnvelopeService
    {
        public int UnwrapCallCount { get; private set; }
        public Task<RecipientKeyEnvelopeResult> UnwrapAsync(UnwrapRecipientKeyRequest request, CancellationToken cancellationToken = default)
        { UnwrapCallCount++; return Task.FromResult(RecipientKeyEnvelopeResult.Unwrapped(new byte[32])); }
        public Task<RecipientKeyEnvelopeResult> WrapAsync(WrapKeyForRecipientRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class FakeCrypto : ICryptographyService
    {
        public int DecryptCallCount { get; private set; }
        public Task<DecryptionResult> DecryptAsync(DecryptionRequest request, CancellationToken cancellationToken = default)
        { DecryptCallCount++; return Task.FromResult(DecryptionResult.Success(Encoding.UTF8.GetBytes("received secret"))); }
        public Task<EncryptionResult> EncryptAsync(EncryptionRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
}
