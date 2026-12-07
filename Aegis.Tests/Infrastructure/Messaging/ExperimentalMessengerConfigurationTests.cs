using Aegis.Infrastructure.Messaging.Matrix;
namespace Aegis.Tests.Infrastructure.Messaging;
[TestClass]
public sealed class ExperimentalMessengerConfigurationTests
{
    [TestMethod]
    public void SeparateOrigin_DoesNotAllowOriginalElement()
    {
        var ordinary = StaticMessengerConfigurationProvider.CreateSandboxDefaults(_ => null);
        var experiment = new ExperimentalMessengerConfiguration(ordinary);
        Assert.IsTrue(experiment.Policy.Evaluate(new("http://localhost:18083/")).IsAllowedInternally);
        Assert.IsTrue(experiment.Policy.Evaluate(ordinary.MatrixBaseUrl.Value).IsAllowedInternally);
        Assert.IsFalse(experiment.Policy.Evaluate(ordinary.ElementWebUrl.Value).IsAllowedInternally);
        Assert.IsFalse(experiment.Policy.Evaluate(new("http://localhost:18084/")).IsAllowedInternally);
    }
    [TestMethod]
    [DataRow("http://localhost:18080/")]
    [DataRow("http://localhost:18084/")]
    [DataRow("http://example.com/")]
    [DataRow("https://example.com/path")]
    [DataRow("https://user@example.com/")]
    public void SharedOrUnsafeOrigin_IsRejected(string uri) =>
        Assert.ThrowsExactly<ArgumentException>(() => new ExperimentalMessengerConfiguration(StaticMessengerConfigurationProvider.CreateSandboxDefaults(_ => null), uri));
}
