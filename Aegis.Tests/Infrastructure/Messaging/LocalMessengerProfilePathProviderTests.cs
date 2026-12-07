using Aegis.Infrastructure.Messaging.WebView2;

namespace Aegis.Tests.Infrastructure.Messaging;

[TestClass]
public sealed class LocalMessengerProfilePathProviderTests
{
    [TestMethod]
    public void GetUserDataFolder_ReturnsAegisSpecificMessengerPath()
    {
        var provider = new LocalMessengerProfilePathProvider();

        var path = provider.GetUserDataFolder();

        StringAssert.Contains(path, "Aegis");
        Assert.IsTrue(path.Contains("Messenger", StringComparison.OrdinalIgnoreCase)
            || path.Contains("Element", StringComparison.OrdinalIgnoreCase));
    }
}
