using System.Text;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Cryptography;
using Aegis.Infrastructure.Cryptography;

namespace Aegis.Tests.Infrastructure.Cryptography;

[TestClass]
public sealed class AesGcmCryptographyServiceTests
{
    [TestMethod]
    public async Task EncryptDecryptAsync_Roundtrip_ReturnsOriginalPlaintext()
    {
        var service = new AesGcmCryptographyService(
            new QueueSecureRandomProvider(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 }));
        var key = CreateKey();
        var plaintext = Encoding.UTF8.GetBytes("Aegis protected payload");

        var encryptionResult = await service.EncryptAsync(CreateEncryptionRequest(plaintext, key));
        var decryptionResult = await service.DecryptAsync(CreateDecryptionRequest(encryptionResult, key));

        Assert.AreEqual(EncryptionStatus.Succeeded, encryptionResult.Status);
        Assert.AreEqual(DecryptionStatus.Succeeded, decryptionResult.Status);
        CollectionAssert.AreEqual(plaintext, decryptionResult.Plaintext);
    }

    [TestMethod]
    public async Task EncryptAsync_RepeatedCalls_ProduceDifferentNonceAndCiphertext()
    {
        var service = new AesGcmCryptographyService(
            new QueueSecureRandomProvider(
                new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 },
                new byte[] { 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1 }));
        var key = CreateKey();
        var plaintext = Encoding.UTF8.GetBytes("same plaintext");

        var first = await service.EncryptAsync(CreateEncryptionRequest(plaintext, key));
        var second = await service.EncryptAsync(CreateEncryptionRequest(plaintext, key));

        Assert.AreEqual(EncryptionStatus.Succeeded, first.Status);
        Assert.AreEqual(EncryptionStatus.Succeeded, second.Status);
        CollectionAssert.AreNotEqual(first.Nonce, second.Nonce);
        CollectionAssert.AreNotEqual(first.Ciphertext, second.Ciphertext);
    }

    [TestMethod]
    public async Task DecryptAsync_TamperedCiphertext_ReturnsAuthenticationFailed()
    {
        var service = new AesGcmCryptographyService(
            new QueueSecureRandomProvider(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 }));
        var key = CreateKey();
        var encryptionResult = await service.EncryptAsync(CreateEncryptionRequest([10, 20, 30], key));

        var tamperedCiphertext = encryptionResult.Ciphertext!.ToArray();
        tamperedCiphertext[0] ^= 0x01;

        var decryptionResult = await service.DecryptAsync(
            CreateDecryptionRequest(encryptionResult with { Ciphertext = tamperedCiphertext }, key));

        Assert.AreEqual(DecryptionStatus.AuthenticationFailed, decryptionResult.Status);
        Assert.IsNull(decryptionResult.Plaintext);
    }

    [TestMethod]
    public async Task DecryptAsync_TamperedTag_ReturnsAuthenticationFailed()
    {
        var service = new AesGcmCryptographyService(
            new QueueSecureRandomProvider(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 }));
        var key = CreateKey();
        var encryptionResult = await service.EncryptAsync(CreateEncryptionRequest([10, 20, 30], key));

        var tamperedTag = encryptionResult.AuthenticationTag!.ToArray();
        tamperedTag[0] ^= 0x01;

        var decryptionResult = await service.DecryptAsync(
            CreateDecryptionRequest(encryptionResult with { AuthenticationTag = tamperedTag }, key));

        Assert.AreEqual(DecryptionStatus.AuthenticationFailed, decryptionResult.Status);
        Assert.IsNull(decryptionResult.Plaintext);
    }

    [TestMethod]
    public async Task EncryptAsync_UnsupportedAlgorithm_ReturnsUnsupportedAlgorithm()
    {
        var service = new AesGcmCryptographyService(
            new QueueSecureRandomProvider(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 }));
        var policy = new EncryptionPolicy(
            EncryptedPayloadVersion.Current,
            new AlgorithmName("AES-128-CBC"),
            KeyScope.LocalUser);

        var result = await service.EncryptAsync(
            new EncryptionRequest([1, 2, 3], CreateKey(), new KeyId("test-key"), policy));

        Assert.AreEqual(EncryptionStatus.UnsupportedAlgorithm, result.Status);
    }

    [TestMethod]
    public async Task EncryptAsync_InvalidKeyLength_ReturnsInvalidKey()
    {
        var service = new AesGcmCryptographyService(
            new QueueSecureRandomProvider(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 }));

        var result = await service.EncryptAsync(
            CreateEncryptionRequest([1, 2, 3], new byte[16]));

        Assert.AreEqual(EncryptionStatus.InvalidKey, result.Status);
    }

    private static EncryptionRequest CreateEncryptionRequest(byte[] plaintext, byte[] key) =>
        new(
            plaintext,
            key,
            new KeyId("test-key"),
            new EncryptionPolicy(
                EncryptedPayloadVersion.Current,
                AlgorithmName.Aes256Gcm,
                KeyScope.LocalUser));

    private static DecryptionRequest CreateDecryptionRequest(EncryptionResult encryptionResult, byte[] key) =>
        new(
            encryptionResult.Ciphertext!,
            encryptionResult.Nonce!,
            encryptionResult.AuthenticationTag!,
            key,
            new KeyId("test-key"),
            encryptionResult.PayloadVersion!.Value,
            encryptionResult.AlgorithmName!.Value);

    private static byte[] CreateKey() =>
        Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();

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
}
