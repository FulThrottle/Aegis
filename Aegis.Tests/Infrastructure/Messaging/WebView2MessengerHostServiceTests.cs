using Aegis.Application.Abstractions.Messaging;
using Aegis.Infrastructure.Messaging.Matrix;
using Aegis.Infrastructure.Messaging.WebView2;

namespace Aegis.Tests.Infrastructure.Messaging;

[TestClass]
public sealed class WebView2MessengerHostServiceTests
{
    private static WebView2MessengerHostService CreateService()
    {
        var configuration = StaticMessengerConfigurationProvider.CreateDevelopmentDefaults();
        return new WebView2MessengerHostService(
            new StaticMessengerConfigurationProvider(configuration),
            new DefaultExternalLinkPolicy(configuration));
    }

    [TestMethod]
    public async Task NavigateAsync_AllowsConfiguredElementEndpoint()
    {
        var result = await CreateService().NavigateAsync(
            new MessengerNavigationRequest(StaticMessengerConfigurationProvider.CreateDevelopmentDefaults().ElementWebUrl.Value));

        Assert.AreEqual(MessengerNavigationStatus.Succeeded, result.Status);
    }

    [TestMethod]
    public async Task NavigateAsync_BlocksExternalEndpoint()
    {
        var result = await CreateService().NavigateAsync(
            new MessengerNavigationRequest(new Uri("https://example.com")));

        Assert.AreEqual(MessengerNavigationStatus.Blocked, result.Status);
    }
}
