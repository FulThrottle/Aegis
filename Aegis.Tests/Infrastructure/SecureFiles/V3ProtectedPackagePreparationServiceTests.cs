using System.Security.Cryptography;
using System.Text;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;
using Aegis.Infrastructure.SecureFiles;

namespace Aegis.Tests.Infrastructure.SecureFiles;

[TestClass]
public sealed class V3ProtectedPackagePreparationServiceTests
{
    private const string ZeroDigest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string OneDigest = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

    [TestMethod]
    public async Task PrepareAsync_Success_ProducesStandardAesGcmPackageAndExactRegistrationDigests()
    {
        var key = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();
        var keyFactory = new ObservedKeyFactory(key);
        var wrapper = new CapturingKeyWrapper();
        var kms = new FakeKmsPolicyClient();
        var service = CreateService(kms, wrapper, keyFactory, new QueueRandomProvider(CreateNonce(10)));

        var result = await service.PrepareAsync(CreateRequest("Захищений текст"));

        Assert.IsTrue(result.Succeeded);
        Assert.IsNotNull(kms.LastRegistration);
        var parsed = new SecurePackageV3Codec().Read(result.Package!);
        Assert.IsTrue(parsed.Succeeded);
        var plaintext = Decrypt(parsed, wrapper.CapturedKey!);
        var inner = new InnerDocumentPayloadCodec().Read(plaintext);
        Assert.AreEqual("Захищений текст", Encoding.UTF8.GetString(inner.Payload!.Content));
        Assert.AreEqual(ToBase64Url(SHA256.HashData(result.Package!.Content)), kms.LastRegistration!.PackageDigest);
        Assert.AreEqual(ToBase64Url(SHA256.HashData(parsed.Aad!)), kms.LastRegistration.AadDigest);
        Assert.IsTrue(key.All(value => value == 0), "The leased DEK buffer must be zeroed after success.");
        CryptographicOperations.ZeroMemory(plaintext);
    }

    [TestMethod]
    public async Task PrepareAsync_RepeatedEncryption_UsesDistinctDekAndNonce()
    {
        var firstKey = Enumerable.Repeat((byte)1, 32).ToArray();
        var secondKey = Enumerable.Repeat((byte)2, 32).ToArray();
        var factory = new QueueKeyFactory(firstKey, secondKey);
        var wrapper = new CapturingKeyWrapper();
        var service = CreateService(
            new FakeKmsPolicyClient(),
            wrapper,
            factory,
            new QueueRandomProvider(CreateNonce(1), CreateNonce(2)));

        var first = await service.PrepareAsync(CreateRequest("same text", "operation-1"));
        var firstWrappedInput = wrapper.CapturedKeys[0];
        var firstNonce = new SecurePackageV3Codec().Read(first.Package!).Nonce;
        var second = await service.PrepareAsync(CreateRequest("same text", "operation-2"));
        var secondWrappedInput = wrapper.CapturedKeys[1];
        var secondNonce = new SecurePackageV3Codec().Read(second.Package!).Nonce;

        CollectionAssert.AreNotEqual(firstWrappedInput, secondWrappedInput);
        CollectionAssert.AreNotEqual(firstNonce, secondNonce);
        CollectionAssert.AreNotEqual(first.Package!.Content, second.Package!.Content);
        Assert.IsTrue(firstKey.All(value => value == 0));
        Assert.IsTrue(secondKey.All(value => value == 0));
    }

    [TestMethod]
    public async Task PreparedPackage_TamperedHeaderCiphertextOrTag_FailsAesGcmAuthentication()
    {
        var key = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();
        var wrapper = new CapturingKeyWrapper();
        var service = CreateService(
            new FakeKmsPolicyClient(),
            wrapper,
            new ObservedKeyFactory(key),
            new QueueRandomProvider(CreateNonce(3)));
        var result = await service.PrepareAsync(CreateRequest("auth text"));
        var codec = new SecurePackageV3Codec();
        var parsed = codec.Read(result.Package!);
        var releasedKey = wrapper.CapturedKey!;

        var changedHeaderBytes = parsed.HeaderBytes!;
        var marker = Encoding.UTF8.GetBytes("grant-1");
        var index = changedHeaderBytes.AsSpan().IndexOf(marker);
        changedHeaderBytes[index + marker.Length - 1] = (byte)'2';
        var changedAad = SecurePackageV3Codec.CreateAad(parsed.FixedPrefix!, changedHeaderBytes);
        AssertAuthenticationFails(releasedKey, parsed.Nonce!, parsed.Ciphertext!, parsed.Tag!, changedAad);

        var changedCiphertext = parsed.Ciphertext!;
        changedCiphertext[0] ^= 1;
        AssertAuthenticationFails(releasedKey, parsed.Nonce!, changedCiphertext, parsed.Tag!, parsed.Aad!);

        var changedTag = parsed.Tag!;
        changedTag[^1] ^= 1;
        AssertAuthenticationFails(releasedKey, parsed.Nonce!, parsed.Ciphertext!, changedTag, parsed.Aad!);

        var changedNonce = parsed.Nonce!;
        changedNonce[0] ^= 1;
        AssertAuthenticationFails(releasedKey, changedNonce, parsed.Ciphertext!, parsed.Tag!, parsed.Aad!);

        var wrongKey = Enumerable.Repeat((byte)0xEE, 32).ToArray();
        AssertAuthenticationFails(wrongKey, parsed.Nonce!, parsed.Ciphertext!, parsed.Tag!, parsed.Aad!);
    }

    [TestMethod]
    public async Task PrepareAsync_WhenRegistrationFails_ReturnsNoPackageAndClearsDek()
    {
        var key = Enumerable.Repeat((byte)7, 32).ToArray();
        var kms = new FakeKmsPolicyClient
        {
            RegisterResult = KmsMutationResult.Failure(KmsMutationStatus.TemporarilyUnavailable, "Unavailable.")
        };
        var service = CreateService(
            kms,
            new CapturingKeyWrapper(),
            new ObservedKeyFactory(key),
            new QueueRandomProvider(CreateNonce(4)));

        var result = await service.PrepareAsync(CreateRequest("failure"));

        Assert.IsFalse(result.Succeeded);
        Assert.IsNull(result.Package);
        Assert.IsTrue(key.All(value => value == 0));
    }

    [TestMethod]
    public async Task PrepareAsync_WhenCancelledDuringWrapping_ThrowsAndClearsDekWithoutRegistration()
    {
        var key = Enumerable.Repeat((byte)8, 32).ToArray();
        using var cancellation = new CancellationTokenSource();
        var kms = new FakeKmsPolicyClient();
        var wrapper = new CancellingKeyWrapper(cancellation);
        var service = CreateService(
            kms,
            wrapper,
            new ObservedKeyFactory(key),
            new QueueRandomProvider(CreateNonce(5)));

        await Assert.ThrowsExactlyAsync<OperationCanceledException>(() =>
            service.PrepareAsync(CreateRequest("cancel"), cancellation.Token));

        Assert.AreEqual(0, kms.RegisterCallCount);
        Assert.IsTrue(key.All(value => value == 0));
    }

    private static V3ProtectedPackagePreparationService CreateService(
        IKmsPolicyClient kms,
        IKmsDataKeyWrapper wrapper,
        IDocumentDataKeyFactory factory,
        ISecureRandomProvider random) =>
        new(kms, wrapper, factory, random, new InnerDocumentPayloadCodec(), new SecurePackageV3Codec());

    private static ProtectedPackagePreparationRequest CreateRequest(string content, string operation = "operation-1") =>
        new(
            new MemoryStream(Encoding.UTF8.GetBytes(content), writable: false),
            new DocumentName("notes.txt"),
            DocumentContentType.PlainText,
            new DocumentAccessPolicy(oneOpen: true, timeToLive: TimeSpan.FromMinutes(5)),
            "recipient-1",
            new OperationId(operation));

    private static PendingDocumentRegistration CreateRegistration() =>
        new(
            "registration-1",
            new SecurePackageDescriptor(
                new DocumentId("document-1"),
                new GrantReference("grant-1"),
                new PolicyDigest(ZeroDigest),
                new RegistrationContextDigest(OneDigest)),
            new DateTimeOffset(2026, 7, 12, 12, 34, 56, TimeSpan.Zero),
            DateTimeOffset.UtcNow.AddMinutes(5), "key-1", "FAKE-TEST-WRAP", "public-key");

    private static byte[] CreateNonce(byte start) =>
        Enumerable.Range(start, 12).Select(value => (byte)value).ToArray();

    private static byte[] Decrypt(SecurePackageV3ReadResult parsed, byte[] key)
    {
        var plaintext = new byte[parsed.Ciphertext!.Length];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(parsed.Nonce!, parsed.Ciphertext, parsed.Tag!, plaintext, parsed.Aad!);
        return plaintext;
    }

    private static void AssertAuthenticationFails(byte[] key, byte[] nonce, byte[] ciphertext, byte[] tag, byte[] aad)
    {
        Assert.ThrowsExactly<AuthenticationTagMismatchException>(() =>
        {
            var plaintext = new byte[ciphertext.Length];
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
        });
    }

    private static string ToBase64Url(byte[] value) =>
        Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private sealed class ObservedKeyFactory : IDocumentDataKeyFactory
    {
        private readonly byte[] _key;
        public ObservedKeyFactory(byte[] key) => _key = key;
        public DocumentDataKeyLease Create() => new(_key);
    }

    private sealed class QueueKeyFactory : IDocumentDataKeyFactory
    {
        private readonly Queue<byte[]> _keys;
        public QueueKeyFactory(params byte[][] keys) => _keys = new(keys);
        public DocumentDataKeyLease Create() => new(_keys.Dequeue());
    }

    private sealed class QueueRandomProvider : ISecureRandomProvider
    {
        private readonly Queue<byte[]> _values;
        public QueueRandomProvider(params byte[][] values) => _values = new(values);
        public byte[] GetBytes(int length)
        {
            var value = _values.Dequeue();
            Assert.HasCount(length, value);
            return value.ToArray();
        }
    }

    private sealed class CapturingKeyWrapper : IKmsDataKeyWrapper
    {
        public List<byte[]> CapturedKeys { get; } = [];
        public byte[]? CapturedKey => CapturedKeys.LastOrDefault();
        public Task<KmsWrappedDataKey> WrapAsync(ReadOnlyMemory<byte> dataKey, PendingDocumentRegistration registration, CancellationToken cancellationToken = default)
        {
            CapturedKeys.Add(dataKey.ToArray());
            return Task.FromResult(new KmsWrappedDataKey("FAKE-TEST-WRAP", [1, 2, 3], "key-1"));
        }
    }

    private sealed class CancellingKeyWrapper : IKmsDataKeyWrapper
    {
        private readonly CancellationTokenSource _source;
        public CancellingKeyWrapper(CancellationTokenSource source) => _source = source;
        public Task<KmsWrappedDataKey> WrapAsync(ReadOnlyMemory<byte> dataKey, PendingDocumentRegistration registration, CancellationToken cancellationToken = default)
        {
            _source.Cancel();
            cancellationToken.ThrowIfCancellationRequested();
            throw new AssertFailedException("Cancellation was not observed.");
        }
    }

    private sealed class FakeKmsPolicyClient : IKmsPolicyClient
    {
        public int RegisterCallCount { get; private set; }
        public RegisterProtectedDocumentRequest? LastRegistration { get; private set; }
        public KmsMutationResult RegisterResult { get; set; } = KmsMutationResult.Success();

        public Task<KmsBeginRegistrationResult> BeginProtectedDocumentRegistrationAsync(BeginProtectedDocumentRegistrationRequest request, CancellationToken cancellationToken = default) =>
            Task.FromResult(KmsBeginRegistrationResult.Success(CreateRegistration()));

        public Task<KmsMutationResult> RegisterProtectedDocumentAsync(RegisterProtectedDocumentRequest request, CancellationToken cancellationToken = default)
        {
            RegisterCallCount++;
            LastRegistration = request;
            return Task.FromResult(RegisterResult);
        }

        public Task<KmsMutationResult> ConfirmProtectedDeliveryAsync(ConfirmProtectedDeliveryRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<KmsMutationResult> ReportProtectedDeliveryFailureAsync(ReportProtectedDeliveryFailureRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<KmsReleaseResult> AuthorizeOpenAsync(AuthorizeOpenRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<KmsReleaseResult> RetryReleaseAsync(DocumentId documentId, OperationId operationId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<KmsMutationResult> RevokeProtectedDocumentAsync(RevokeProtectedDocumentRequest request, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
}
