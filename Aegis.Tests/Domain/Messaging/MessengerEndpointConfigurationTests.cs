using Aegis.Domain.Messaging;

namespace Aegis.Tests.Domain.Messaging;

[TestClass]
public sealed class MessengerEndpointConfigurationTests
{
    [TestMethod]
    public void Constructor_AcceptsValidServerNameMatrixUrlAndElementUrl()
    {
        var configuration = new MessengerEndpointConfiguration(
            new MatrixServerName("cryptor.zt"),
            new MatrixBaseUrl(new Uri("http://cryptor.zt:8008")),
            new ElementWebUrl(new Uri("http://cryptor.zt:8080")));

        Assert.AreEqual("cryptor.zt", configuration.ServerName.Value);
        Assert.AreEqual("cryptor.zt", configuration.MatrixBaseUrl.Value.Host);
        Assert.AreEqual("cryptor.zt", configuration.ElementWebUrl.Value.Host);
    }
}
