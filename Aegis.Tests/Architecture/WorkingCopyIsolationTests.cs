using Aegis.Infrastructure.Messaging.WebView2;

namespace Aegis.Tests.Architecture;

[TestClass]
public sealed class WorkingCopyIsolationTests
{
    [TestMethod]
    public void WorkingCopy_UsesSeparateLocalStateFromOriginal()
    {
        var path = new LocalMessengerProfilePathProvider().GetUserDataFolder();
        var expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "AegisSandbox", "Messenger", "ElementWebView2");
        Assert.AreEqual(expected, path);

        var composition = ArchitectureTestFiles.Read(ArchitectureTestFiles.ProjectPath("Aegis.App",
            Path.Combine("Composition", "AppCompositionRoot.cs")));
        var startup = ArchitectureTestFiles.Read(ArchitectureTestFiles.ProjectPath("Aegis.App", "App.xaml.cs"));
        StringAssert.Contains(composition, "\"AegisSandbox\"");
        StringAssert.Contains(startup, "\"AegisSandbox\"");
        Assert.IsFalse(composition.Contains("\"Aegis\"", StringComparison.Ordinal));
        Assert.IsFalse(startup.Contains("\"Aegis\"", StringComparison.Ordinal));
    }

    [TestMethod]
    [DoNotParallelize]
    public void WorkingCopy_DoesNotInheritOriginalKmsEndpoint()
    {
        var names = new[] { "AEGIS_KMS_BASE_URI", "AEGIS_KMS_ALLOW_LOOPBACK_HTTP",
            "AEGIS_SANDBOX_KMS_BASE_URI", "AEGIS_SANDBOX_KMS_ALLOW_LOOPBACK_HTTP" };
        var previous = names.ToDictionary(name => name, Environment.GetEnvironmentVariable);
        try
        {
            Environment.SetEnvironmentVariable(names[0], "https://original-kms.invalid");
            Environment.SetEnvironmentVariable(names[1], "true");
            Environment.SetEnvironmentVariable(names[2], null);
            Environment.SetEnvironmentVariable(names[3], null);
            var disabled = Aegis.Infrastructure.SecureFiles.KmsRuntimeOptions.FromEnvironment();
            Assert.IsTrue(disabled.IsConfigured);
            Assert.AreEqual("http://127.0.0.1:18081/", disabled.BaseUri!.AbsoluteUri);

            Environment.SetEnvironmentVariable(names[2], "https://copy-kms.invalid");
            var configured = Aegis.Infrastructure.SecureFiles.KmsRuntimeOptions.FromEnvironment();
            Assert.IsTrue(configured.IsConfigured);
            Assert.AreEqual("copy-kms.invalid", configured.BaseUri!.Host);
            Assert.IsFalse(configured.AllowLoopbackHttp);
        }
        finally
        {
            foreach (var name in names) Environment.SetEnvironmentVariable(name, previous[name]);
        }
    }
}
