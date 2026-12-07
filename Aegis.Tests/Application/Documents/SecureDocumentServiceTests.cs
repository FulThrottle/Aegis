using System.Text;
using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Documents;
using Aegis.Domain.Cryptography;
using Aegis.Domain.Documents;
using Aegis.Infrastructure.Cryptography;

namespace Aegis.Tests.Application.Documents;

[TestClass]
public sealed class SecureDocumentServiceTests
{
    [TestMethod]
    public async Task OpenForViewingAsync_CallsProtectedActionGateBeforeWorkflow()
    {
        var gate = new FakeProtectedActionGate(ProtectedActionResult.Allowed());
        var service = new SecureDocumentService(gate);

        await service.OpenForViewingAsync(CreateRequest());

        Assert.AreEqual(1, gate.CallCount);
        StringAssert.Contains(gate.LastRequest?.Reason, "protected secure document");
    }

    [TestMethod]
    public async Task OpenForViewingAsync_WhenGateAllows_ReturnsNotImplementedUntilDecryptAndViewerExist()
    {
        var gate = new FakeProtectedActionGate(ProtectedActionResult.Allowed());
        var service = new SecureDocumentService(gate);

        var result = await service.OpenForViewingAsync(CreateRequest());

        Assert.AreEqual(OpenSecureDocumentStatus.NotImplemented, result.Status);
        Assert.IsFalse(result.Succeeded);
    }

    [TestMethod]
    public async Task PrepareAsync_PlainTextDocument_ReturnsEncryptedDescriptorAndPayload()
    {
        var plaintext = Encoding.UTF8.GetBytes("Aegis document preview");
        var service = CreateCryptoBackedService(
            ProtectedActionResult.Allowed(),
            new FakeDocumentContentReader(
                plaintext,
                new DocumentName("notes.txt"),
                DocumentContentType.PlainText,
                plaintext.Length));

        var result = await service.PrepareAsync(new PrepareDocumentRequest("notes.txt", CreateAccessPolicy()));

        Assert.AreEqual(PrepareDocumentStatus.Succeeded, result.Status);
        Assert.IsNotNull(result.Descriptor);
        Assert.IsNotNull(result.EncryptedPayload);
        Assert.AreEqual(DocumentLifecycleState.Encrypted, result.Descriptor.LifecycleState);
        Assert.AreEqual(DocumentContentType.PlainText, result.Descriptor.Metadata.ContentType);
        CollectionAssert.AreNotEqual(plaintext, result.EncryptedPayload.Ciphertext);
    }

    [TestMethod]
    public async Task OpenForViewingAsync_PreparedPlainTextDocument_ReturnsPreviewAfterProtectedGate()
    {
        var plaintext = Encoding.UTF8.GetBytes("open only after auth");
        var gate = new FakeProtectedActionGate(ProtectedActionResult.Allowed());
        var service = CreateCryptoBackedService(
            gate,
            new FakeDocumentContentReader(
                plaintext,
                new DocumentName("notes.txt"),
                DocumentContentType.PlainText,
                plaintext.Length));
        var prepareResult = await service.PrepareAsync(new PrepareDocumentRequest("notes.txt", CreateAccessPolicy()));

        var openResult = await service.OpenForViewingAsync(
            new OpenSecureDocumentRequest(prepareResult.Descriptor!.Metadata.Id, prepareResult.Descriptor.AccessPolicy)
            {
                Descriptor = prepareResult.Descriptor,
                EncryptedPayload = prepareResult.EncryptedPayload
            });

        Assert.AreEqual(1, gate.CallCount);
        Assert.AreEqual(OpenSecureDocumentStatus.Succeeded, openResult.Status);
        Assert.IsNotNull(openResult.PreviewSession);
        await using var previewSession = openResult.PreviewSession;
        using var reader = new StreamReader(previewSession!.ContentStream, Encoding.UTF8);
        Assert.AreEqual("open only after auth", await reader.ReadToEndAsync());
    }

    [TestMethod]
    public async Task OpenForViewingAsync_OneOpenPolicy_AllowsOnlyFirstSuccessfulPreview()
    {
        var plaintext = Encoding.UTF8.GetBytes("one open document");
        var policy = new DocumentAccessPolicy(
            oneOpen: true,
            timeToLive: TimeSpan.FromMinutes(5),
            expiresAt: DateTimeOffset.UtcNow.AddMinutes(5));
        var service = CreateCryptoBackedService(
            ProtectedActionResult.Allowed(),
            new FakeDocumentContentReader(
                plaintext,
                new DocumentName("one-open.txt"),
                DocumentContentType.PlainText,
                plaintext.Length));
        var prepareResult = await service.PrepareAsync(new PrepareDocumentRequest("one-open.txt", policy));
        var request = new OpenSecureDocumentRequest(prepareResult.Descriptor!.Metadata.Id, policy)
        {
            Descriptor = prepareResult.Descriptor,
            EncryptedPayload = prepareResult.EncryptedPayload
        };

        var firstResult = await service.OpenForViewingAsync(request);
        await using var firstSession = firstResult.PreviewSession;
        var secondResult = await service.OpenForViewingAsync(request);

        Assert.AreEqual(OpenSecureDocumentStatus.Succeeded, firstResult.Status);
        Assert.AreEqual(OpenSecureDocumentStatus.OneOpenAlreadyUsed, secondResult.Status);
        Assert.IsNull(secondResult.PreviewSession);
    }

    [TestMethod]
    public async Task OpenForViewingAsync_ExpiredPolicy_DoesNotDecryptOrExposePreview()
    {
        var gate = new FakeProtectedActionGate(ProtectedActionResult.Allowed());
        var cryptographyService = new CountingCryptographyService();
        var keyManagementService = new FakeKeyManagementService();
        var expiredPolicy = new DocumentAccessPolicy(expiresAt: DateTimeOffset.UtcNow.AddMinutes(-1));
        var service = new SecureDocumentService(
            gate,
            new FakeDocumentContentReader([], new DocumentName("notes.txt"), DocumentContentType.PlainText, 0),
            cryptographyService,
            keyManagementService);

        var result = await service.OpenForViewingAsync(
            new OpenSecureDocumentRequest(new DocumentId("expired-document"), expiredPolicy)
            {
                Descriptor = CreateDescriptor(expiredPolicy),
                EncryptedPayload = CreateEncryptedPayload()
            });

        Assert.AreEqual(OpenSecureDocumentStatus.Expired, result.Status);
        Assert.IsNull(result.PreviewSession);
        Assert.AreEqual(0, cryptographyService.DecryptCallCount);
        Assert.AreEqual(0, keyManagementService.GetActiveKeyCallCount);
    }

    [TestMethod]
    public async Task OpenForViewingAsync_WhenGateDenies_DoesNotDecryptOrExposePreview()
    {
        var gate = new FakeProtectedActionGate(
            ProtectedActionResult.DeniedTerminateRequired(AuthenticationStatus.Failed, "Authentication failed."));
        var cryptographyService = new CountingCryptographyService();
        var keyManagementService = new FakeKeyManagementService();
        var service = new SecureDocumentService(
            gate,
            new FakeDocumentContentReader([], new DocumentName("notes.txt"), DocumentContentType.PlainText, 0),
            cryptographyService,
            keyManagementService);

        var result = await service.OpenForViewingAsync(
            new OpenSecureDocumentRequest(new DocumentId("document-1"), CreateAccessPolicy())
            {
                Descriptor = CreateDescriptor(),
                EncryptedPayload = CreateEncryptedPayload()
            });

        Assert.AreEqual(OpenSecureDocumentStatus.AccessDenied, result.Status);
        Assert.IsNull(result.PreviewSession);
        Assert.AreEqual(0, cryptographyService.DecryptCallCount);
        Assert.AreEqual(0, keyManagementService.GetActiveKeyCallCount);
    }

    [TestMethod]
    public async Task PrepareAsync_UnsupportedFormat_ReturnsUnsupportedFormat()
    {
        var service = CreateCryptoBackedService(
            ProtectedActionResult.Allowed(),
            new FakeDocumentContentReader([1, 2, 3], new DocumentName("report.pdf"), DocumentContentType.Pdf, 3));

        var result = await service.PrepareAsync(new PrepareDocumentRequest("report.pdf", CreateAccessPolicy()));

        Assert.AreEqual(PrepareDocumentStatus.UnsupportedFormat, result.Status);
        Assert.IsNull(result.EncryptedPayload);
    }

    [TestMethod]
    public async Task OpenForViewingAsync_WhenGateDenies_ReturnsAccessDenied()
    {
        var gate = new FakeProtectedActionGate(
            ProtectedActionResult.DeniedTerminateRequired(AuthenticationStatus.Failed, "Authentication failed."));
        var service = new SecureDocumentService(gate);

        var result = await service.OpenForViewingAsync(CreateRequest());

        Assert.AreEqual(OpenSecureDocumentStatus.AccessDenied, result.Status);
        Assert.AreEqual("Authentication failed.", result.FailureReason);
    }

    [TestMethod]
    public async Task OpenAsync_UsesSameProtectedGateAsOpenForViewingAsync()
    {
        var gate = new FakeProtectedActionGate(
            ProtectedActionResult.DeniedTerminateRequired(AuthenticationStatus.Cancelled, "Authentication cancelled."));
        var service = new SecureDocumentService(gate);

        var result = await service.OpenAsync(CreateRequest());

        Assert.AreEqual(1, gate.CallCount);
        Assert.AreEqual(OpenSecureDocumentStatus.AccessDenied, result.Status);
    }

    private static OpenSecureDocumentRequest CreateRequest() =>
        new(
            new DocumentId("document-1"),
            CreateAccessPolicy());

    private static DocumentAccessPolicy CreateAccessPolicy() =>
        new(
            timeToLive: TimeSpan.FromMinutes(5),
            expiresAt: DateTimeOffset.UtcNow.AddMinutes(5));

    private static SecureDocumentService CreateCryptoBackedService(
        ProtectedActionResult gateResult,
        IDocumentContentReader contentReader) =>
        CreateCryptoBackedService(new FakeProtectedActionGate(gateResult), contentReader);

    private static SecureDocumentService CreateCryptoBackedService(
        IProtectedActionGate gate,
        IDocumentContentReader contentReader)
    {
        var randomProvider = new QueueSecureRandomProvider(
            Enumerable.Range(1, 32).Select(value => (byte)value).ToArray(),
            Enumerable.Range(33, 12).Select(value => (byte)value).ToArray());
        var cryptographyService = new AesGcmCryptographyService(randomProvider);
        var keyManagementService = new InMemoryKeyManagementService(randomProvider);

        return new SecureDocumentService(
            gate,
            contentReader,
            cryptographyService,
            keyManagementService);
    }

    private static SecureDocumentDescriptor CreateDescriptor(DocumentAccessPolicy? accessPolicy = null) =>
        new(
            new SecureDocumentMetadata(
                new DocumentId("document-1"),
                new DocumentName("notes.txt"),
                DocumentContentType.PlainText,
                3,
                DateTimeOffset.UtcNow),
            DocumentLifecycleState.Encrypted,
            accessPolicy ?? CreateAccessPolicy(),
            new EncryptionPolicy(
                EncryptedPayloadVersion.Current,
                AlgorithmName.Aes256Gcm,
                KeyScope.LocalUser));

    private static EncryptedDocumentPayload CreateEncryptedPayload() =>
        new(
            [1, 2, 3],
            [4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31],
            new KeyId("test-key"),
            EncryptedPayloadVersion.Current,
            AlgorithmName.Aes256Gcm);

    private sealed class FakeDocumentContentReader : IDocumentContentReader
    {
        private readonly byte[] _content;
        private readonly DocumentName _name;
        private readonly DocumentContentType _contentType;
        private readonly long _sizeInBytes;

        public FakeDocumentContentReader(
            byte[] content,
            DocumentName name,
            DocumentContentType contentType,
            long sizeInBytes)
        {
            _content = content;
            _name = name;
            _contentType = contentType;
            _sizeInBytes = sizeInBytes;
        }

        public Task<DocumentStreamResult> OpenReadAsync(string path, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();

            return Task.FromResult(
                DocumentStreamResult.Success(
                    new MemoryStream(_content.ToArray(), writable: false),
                    _name,
                    _contentType,
                    _sizeInBytes));
        }
    }

    private sealed class QueueSecureRandomProvider : ISecureRandomProvider
    {
        private readonly Queue<byte[]> _buffers;

        public QueueSecureRandomProvider(params byte[][] buffers)
        {
            _buffers = new Queue<byte[]>(buffers);
        }

        public byte[] GetBytes(int length)
        {
            var buffer = _buffers.Dequeue();
            if (buffer.Length != length)
            {
                Assert.Fail($"Expected random buffer length {length}, but got {buffer.Length}.");
            }

            return buffer.ToArray();
        }
    }

    private sealed class CountingCryptographyService : ICryptographyService
    {
        public int DecryptCallCount { get; private set; }

        public Task<EncryptionResult> EncryptAsync(
            EncryptionRequest request,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(EncryptionResult.NotImplemented());

        public Task<DecryptionResult> DecryptAsync(
            DecryptionRequest request,
            CancellationToken cancellationToken = default)
        {
            DecryptCallCount++;
            return Task.FromResult(DecryptionResult.NotImplemented());
        }
    }

    private sealed class FakeKeyManagementService : IKeyManagementService
    {
        public int GetActiveKeyCallCount { get; private set; }

        public Task<KeyManagementResult> CreateKeyAsync(
            CreateKeyRequest request,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(KeyManagementResult.NotImplemented());

        public Task<KeyManagementResult> GetActiveKeyAsync(
            KeyScope scope,
            CancellationToken cancellationToken = default)
        {
            GetActiveKeyCallCount++;
            return Task.FromResult(KeyManagementResult.NotImplemented());
        }

        public Task<KeyManagementResult> RotateKeyAsync(
            KeyScope scope,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(KeyManagementResult.NotImplemented());
    }

    private sealed class FakeProtectedActionGate : IProtectedActionGate
    {
        private readonly ProtectedActionResult _result;

        public FakeProtectedActionGate(ProtectedActionResult result)
        {
            _result = result;
        }

        public int CallCount { get; private set; }

        public ProtectedActionRequest? LastRequest { get; private set; }

        public Task<ProtectedActionResult> AuthenticateForProtectedActionAsync(
            ProtectedActionRequest request,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CallCount++;
            LastRequest = request;

            return Task.FromResult(_result);
        }
    }
}
