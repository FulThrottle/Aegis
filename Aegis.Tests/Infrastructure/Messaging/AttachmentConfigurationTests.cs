using Aegis.Infrastructure.Messaging.WebView2;
using Aegis.Infrastructure.SecureFiles;

namespace Aegis.Tests.Infrastructure.Messaging;

[TestClass]
public sealed class AttachmentConfigurationTests
{
    [TestMethod]
    public void IdeDefaultUsesIsolatedStandAndNeverOriginalSettings()
    {
        var options = KmsRuntimeOptions.FromSettings(name => name.StartsWith("AEGIS_SANDBOX_") ? null : "https://original.invalid");
        Assert.IsTrue(options.IsConfigured);
        Assert.AreEqual("http://127.0.0.1:18081/", options.BaseUri!.AbsoluteUri);
    }

    [TestMethod]
    public void ExplicitInvalidOrUnapprovedHttpDoesNotFallBack()
    {
        foreach (var endpoint in new[] { "", "broken", "http://remote.invalid", "http://localhost:9999" })
        {
            var options = KmsRuntimeOptions.FromSettings(name => name.EndsWith("BASE_URI") ? endpoint : null);
            Assert.IsFalse(options.IsConfigured);
        }
    }

    [TestMethod]
    public void DownloadFrameRequiresExactElementOriginAndPath()
    {
        var page = new Uri("http://localhost:18080/#/room/test");
        Assert.IsTrue(ElementAttachmentFramePolicy.IsTrustedDownloadFrame(new Uri("http://localhost:18080/usercontent/"), page));
        foreach (var url in new[] { "http://evil.invalid/usercontent/", "http://localhost:18081/usercontent/",
            "https://localhost:18080/usercontent/", "http://x@localhost:18080/usercontent/", "http://localhost:18080/widget/",
            "http://localhost:18080/usercontent/?redirect=x", "http://localhost:18080/usercontent/#x", "blob:null/123" })
            Assert.IsFalse(ElementAttachmentFramePolicy.IsTrustedDownloadFrame(new Uri(url), page), url);
    }
}
