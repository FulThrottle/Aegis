using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Cryptography;
using Aegis.Infrastructure.Cryptography;

namespace Aegis.Tests.Infrastructure.Cryptography;

[TestClass]
public sealed class InMemoryKeyManagementServiceTests
{
    [TestMethod]
    public async Task CreateKeyAsync_Aes256Gcm_ReturnsValidKeyHandle()
    {
        var keyMaterial = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();
        var service = new InMemoryKeyManagementService(new QueueSecureRandomProvider(keyMaterial));

        var result = await service.CreateKeyAsync(new CreateKeyRequest(KeyScope.LocalUser, AlgorithmName.Aes256Gcm));

        Assert.AreEqual(KeyManagementStatus.Succeeded, result.Status);
        Assert.IsTrue(result.Succeeded);
        Assert.IsNotNull(result.KeyId);
        Assert.IsNotNull(result.KeyHandle);
        Assert.AreEqual(KeyScope.LocalUser, result.Scope);
        Assert.AreEqual(KeyLifecycleState.Active, result.LifecycleState);
        Assert.AreEqual(AlgorithmName.Aes256Gcm, result.KeyHandle.AlgorithmName);
    }

    [TestMethod]
    public async Task CreateKeyAsync_Aes256GcmKeyMaterial_IsThirtyTwoBytes()
    {
        var keyMaterial = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();
        var service = new InMemoryKeyManagementService(new QueueSecureRandomProvider(keyMaterial));

        var result = await service.CreateKeyAsync(new CreateKeyRequest(KeyScope.LocalUser, AlgorithmName.Aes256Gcm));

        Assert.AreEqual(KeyManagementStatus.Succeeded, result.Status);
        Assert.HasCount(32, result.KeyHandle!.KeyMaterial);
        CollectionAssert.AreEqual(keyMaterial, result.KeyHandle.KeyMaterial);
    }

    [TestMethod]
    public async Task GetActiveKeyAsync_ReturnsLatestActiveKeyForScope()
    {
        var firstKeyMaterial = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();
        var secondKeyMaterial = Enumerable.Range(33, 32).Select(value => (byte)value).ToArray();
        var service = new InMemoryKeyManagementService(
            new QueueSecureRandomProvider(firstKeyMaterial, secondKeyMaterial));

        await service.CreateKeyAsync(new CreateKeyRequest(KeyScope.LocalUser, AlgorithmName.Aes256Gcm));
        var latest = await service.CreateKeyAsync(new CreateKeyRequest(KeyScope.LocalUser, AlgorithmName.Aes256Gcm));
        var active = await service.GetActiveKeyAsync(KeyScope.LocalUser);

        Assert.AreEqual(KeyManagementStatus.Succeeded, active.Status);
        Assert.AreEqual(latest.KeyId, active.KeyId);
        Assert.AreEqual(KeyLifecycleState.Active, active.LifecycleState);
        CollectionAssert.AreEqual(secondKeyMaterial, active.KeyHandle!.KeyMaterial);
    }

    [TestMethod]
    public async Task GetActiveKeyAsync_ReplacedKey_IsNotReturnedAsActive()
    {
        var firstKeyMaterial = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();
        var secondKeyMaterial = Enumerable.Range(33, 32).Select(value => (byte)value).ToArray();
        var service = new InMemoryKeyManagementService(
            new QueueSecureRandomProvider(firstKeyMaterial, secondKeyMaterial));

        var first = await service.CreateKeyAsync(new CreateKeyRequest(KeyScope.LocalUser, AlgorithmName.Aes256Gcm));
        await service.CreateKeyAsync(new CreateKeyRequest(KeyScope.LocalUser, AlgorithmName.Aes256Gcm));
        var active = await service.GetActiveKeyAsync(KeyScope.LocalUser);

        Assert.AreNotEqual(first.KeyId, active.KeyId);
        Assert.AreEqual(KeyLifecycleState.Active, active.LifecycleState);
    }

    [TestMethod]
    public async Task CreateKeyAsync_UnsupportedAlgorithm_ReturnsUnsupportedAlgorithm()
    {
        var service = new InMemoryKeyManagementService(new QueueSecureRandomProvider());

        var result = await service.CreateKeyAsync(
            new CreateKeyRequest(KeyScope.LocalUser, new AlgorithmName("AES-128-CBC")));

        Assert.AreEqual(KeyManagementStatus.UnsupportedAlgorithm, result.Status);
        Assert.IsNull(result.KeyHandle);
    }

    [TestMethod]
    public async Task KeyHandle_KeyMaterial_ReturnsCopy()
    {
        var keyMaterial = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();
        var service = new InMemoryKeyManagementService(new QueueSecureRandomProvider(keyMaterial));

        var result = await service.CreateKeyAsync(new CreateKeyRequest(KeyScope.LocalUser, AlgorithmName.Aes256Gcm));
        var returnedKeyMaterial = result.KeyHandle!.KeyMaterial;
        returnedKeyMaterial[0] = 255;

        Assert.AreEqual(1, result.KeyHandle.KeyMaterial[0]);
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
}
