using Aegis.Domain.Messaging;
using Aegis.Infrastructure.Messaging.Matrix;
using Aegis.Infrastructure.Messaging.WebView2;

namespace Aegis.Tests.Infrastructure.Messaging;

[TestClass]
public sealed class DefaultExternalLinkPolicyTests
{
    [TestMethod]
    public void Evaluate_BlocksUnconfiguredSchemeAndPort()
    {
        var policy = new DefaultExternalLinkPolicy(StaticMessengerConfigurationProvider.CreateDevelopmentDefaults());

        var result = policy.Evaluate(new Uri("http://cryptor.zt:8008/_matrix/client/versions"));

        Assert.AreEqual(ExternalNavigationDecision.Block, result.Decision);
    }

    [TestMethod]
    public void Evaluate_BlocksExternalUrls()
    {
        var policy = new DefaultExternalLinkPolicy(StaticMessengerConfigurationProvider.CreateDevelopmentDefaults());

        var result = policy.Evaluate(new Uri("https://example.com"));

        Assert.AreEqual(ExternalNavigationDecision.Block, result.Decision);
    }

    [TestMethod]
    public void Evaluate_BlocksNonHttpSchemesEvenForInternalHost()
    {
        var policy = new DefaultExternalLinkPolicy(StaticMessengerConfigurationProvider.CreateDevelopmentDefaults());

        var result = policy.Evaluate(new Uri("ftp://cryptor.zt/config"));

        Assert.AreEqual(ExternalNavigationDecision.Block, result.Decision);
    }
}
