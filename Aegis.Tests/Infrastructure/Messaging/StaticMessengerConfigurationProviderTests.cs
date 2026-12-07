using Aegis.Infrastructure.Messaging.Matrix;

namespace Aegis.Tests.Infrastructure.Messaging;
[TestClass]
public sealed class StaticMessengerConfigurationProviderTests
{
    [TestMethod]
    public async Task WithoutLauncherSettings_DefaultsToIsolatedLocalStand()
    {
        var provider = new StaticMessengerConfigurationProvider(StaticMessengerConfigurationProvider.CreateSandboxDefaults(_ => null));
        var result = await provider.GetConfigurationAsync();
        Assert.IsTrue(result.Succeeded);
        Assert.IsNotNull(result.Configuration);
        Assert.AreEqual("aegis.localhost", result.Configuration.ServerName.Value);
        Assert.AreEqual(new Uri("http://localhost:18008"), result.Configuration.MatrixBaseUrl.Value);
        Assert.AreEqual(new Uri("http://localhost:18084"), result.Configuration.ElementWebUrl.Value);
    }
    [TestMethod]
    public void ExplicitSandboxEndpointsOverrideDefaultsAndRejectRemoteHttp()
    {
        string? Settings(string name) => name switch
        {
            "AEGIS_SANDBOX_MATRIX_SERVER_NAME" => "test.example",
            "AEGIS_SANDBOX_MATRIX_BASE_URI" => "https://matrix.test.example:8448",
            "AEGIS_SANDBOX_ELEMENT_BASE_URI" => "https://element.test.example:8443",
            _ => null
        };
        var result = StaticMessengerConfigurationProvider.CreateSandboxDefaults(Settings);
        Assert.AreEqual("test.example", result.ServerName.Value);
        Assert.AreEqual(new Uri("https://element.test.example:8443"), result.ElementWebUrl.Value);
        Assert.ThrowsExactly<ArgumentException>(() => StaticMessengerConfigurationProvider.CreateSandboxDefaults(
            name => name == "AEGIS_SANDBOX_ELEMENT_BASE_URI" ? "http://remote.example" : null));
    }
}
