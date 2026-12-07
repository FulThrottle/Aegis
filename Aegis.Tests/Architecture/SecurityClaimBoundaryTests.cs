using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Cryptography;
using Aegis.Domain.Messaging;
using Aegis.Infrastructure.Cryptography;
using Aegis.Infrastructure.Messaging.Matrix;
using Aegis.Infrastructure.Messaging.WebView2;

namespace Aegis.Tests.Architecture;

[TestClass]
public sealed class SecurityClaimBoundaryTests
{
    [TestMethod]
    public async Task AesGcmCryptographyService_RejectsUnsupportedAlgorithms()
    {
        var service = new AesGcmCryptographyService(new DotNetSecureRandomProvider());
        var policy = new EncryptionPolicy(
            EncryptedPayloadVersion.Current,
            new AlgorithmName("AES-128-CBC"),
            KeyScope.LocalUser);

        var encryptionResult = await service.EncryptAsync(
            new EncryptionRequest(
                [1, 2, 3],
                new byte[32],
                new KeyId("test-key"),
                policy));

        var decryptionResult = await service.DecryptAsync(
            new DecryptionRequest(
                [1, 2, 3],
                new byte[12],
                new byte[16],
                new byte[32],
                new KeyId("test-key"),
                EncryptedPayloadVersion.Current,
                new AlgorithmName("AES-128-CBC")));

        Assert.AreEqual(EncryptionStatus.UnsupportedAlgorithm, encryptionResult.Status);
        Assert.AreEqual(DecryptionStatus.UnsupportedAlgorithm, decryptionResult.Status);
    }

    [TestMethod]
    public void DefaultExternalLinkPolicy_BlocksExternalUrlsByDefault()
    {
        var policy = new DefaultExternalLinkPolicy(
            StaticMessengerConfigurationProvider.CreateDevelopmentDefaults());

        var result = policy.Evaluate(new Uri("https://example.com"));

        Assert.AreEqual(ExternalNavigationDecision.Block, result.Decision);
    }
}
