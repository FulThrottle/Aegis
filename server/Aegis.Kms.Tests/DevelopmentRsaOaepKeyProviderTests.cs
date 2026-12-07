using System.Security.Cryptography;
using Aegis.Kms.Application.Keys;
using Aegis.Kms.Infrastructure.Keys;

namespace Aegis.Kms.Tests;

[TestClass]
public sealed class DevelopmentRsaOaepKeyProviderTests
{
    [TestMethod]
    public async Task External_private_key_unwraps_aes256_material_and_dispose_zeroes_lease()
    {
        await using var context = await ProviderContext.CreateAsync();
        var descriptor = await context.Provider.GetDescriptorAsync();
        Assert.IsNotNull(descriptor);
        Assert.AreEqual(DevelopmentRsaOaepKeyProvider.Algorithm, descriptor.Algorithm);

        using var publicRsa = RSA.Create();
        publicRsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(descriptor.PublicKey), out _);
        var documentKey = RandomNumberGenerator.GetBytes(32);
        var wrapped = publicRsa.Encrypt(documentKey, RSAEncryptionPadding.OaepSHA256);

        var result = await context.Provider.UnwrapAsync(new(descriptor.KeyId, descriptor.Algorithm, wrapped));
        Assert.AreEqual(KeyUnwrapStatus.Succeeded, result.Status);
        Assert.IsNotNull(result.Lease);
        CollectionAssert.AreEqual(documentKey, result.Lease.Material.ToArray());

        var observedMemory = result.Lease.Material;
        result.Lease.Dispose();
        Assert.IsTrue(result.Lease.IsDisposed);
        CollectionAssert.AreEqual(new byte[32], observedMemory.ToArray());
    }

    [TestMethod]
    public async Task Tampered_ciphertext_and_wrong_key_version_fail_closed()
    {
        await using var context = await ProviderContext.CreateAsync();
        var descriptor = await context.Provider.GetDescriptorAsync();
        Assert.IsNotNull(descriptor);
        using var publicRsa = RSA.Create();
        publicRsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(descriptor.PublicKey), out _);
        var wrapped = publicRsa.Encrypt(RandomNumberGenerator.GetBytes(32), RSAEncryptionPadding.OaepSHA256);
        wrapped[^1] ^= 0x01;

        var tampered = await context.Provider.UnwrapAsync(new(descriptor.KeyId, descriptor.Algorithm, wrapped));
        var wrongVersion = await context.Provider.UnwrapAsync(new("other-key", descriptor.Algorithm, wrapped));

        Assert.AreEqual(KeyUnwrapStatus.InvalidWrappedKey, tampered.Status);
        Assert.IsNull(tampered.Lease);
        Assert.AreEqual(KeyUnwrapStatus.UnsupportedKeyOrAlgorithm, wrongVersion.Status);
        Assert.IsNull(wrongVersion.Lease);
    }

    [TestMethod]
    public async Task Missing_external_private_key_keeps_provider_not_ready()
    {
        var provider = new DevelopmentRsaOaepKeyProvider(
            Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"), "missing.pem"), "development-v1");

        Assert.IsFalse(await provider.IsReadyAsync());
        Assert.IsNull(await provider.GetDescriptorAsync());
    }

    private sealed class ProviderContext : IAsyncDisposable
    {
        private ProviderContext(string directory, DevelopmentRsaOaepKeyProvider provider)
        {
            DirectoryPath = directory;
            Provider = provider;
        }

        private string DirectoryPath { get; }
        public DevelopmentRsaOaepKeyProvider Provider { get; }

        public static async Task<ProviderContext> CreateAsync()
        {
            var directory = Path.Combine(Path.GetTempPath(), "AegisKmsProviderTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var path = Path.Combine(directory, "development-private-key.pem");
            using var rsa = RSA.Create(2048);
            var pem = new string(PemEncoding.Write("PRIVATE KEY", rsa.ExportPkcs8PrivateKey()));
            await File.WriteAllTextAsync(path, pem);
            return new(directory, new DevelopmentRsaOaepKeyProvider(path, "development-v1"));
        }

        public ValueTask DisposeAsync()
        {
            if (Directory.Exists(DirectoryPath))
            {
                Directory.Delete(DirectoryPath, recursive: true);
            }

            return ValueTask.CompletedTask;
        }
    }
}
