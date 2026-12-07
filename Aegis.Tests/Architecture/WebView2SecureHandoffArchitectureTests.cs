namespace Aegis.Tests.Architecture;

[TestClass]
public sealed class WebView2SecureHandoffArchitectureTests
{
    [TestMethod]
    public void MessengerHost_InterceptsDownloadsAndDisablesNativeBridgeSurfaces()
    {
        var source = ArchitectureTestFiles.Read(ArchitectureTestFiles.ProjectPath("Aegis.App", "MainWindow.ExperimentalMessenger.cs"));
        StringAssert.Contains(source, "DownloadStarting += ExperimentalMessengerWebView_DownloadStarting");
        StringAssert.Contains(source, "AreHostObjectsAllowed = false");
        StringAssert.Contains(source, "IsWebMessageEnabled = false");
        StringAssert.Contains(source, "CoreWebView2BrowsingDataKinds.DiskCache");
        StringAssert.Contains(source, "CoreWebView2BrowsingDataKinds.DownloadHistory");

        foreach (var path in Directory.EnumerateFiles(
            Path.Combine(ArchitectureTestFiles.RepositoryRoot, "Aegis.App"), "*.cs", SearchOption.TopDirectoryOnly))
        {
            var appSource = ArchitectureTestFiles.Read(path);
            Assert.IsFalse(appSource.Contains("AddHostObjectToScript", StringComparison.Ordinal), path);
            Assert.IsFalse(appSource.Contains("WebMessageReceived +=", StringComparison.Ordinal), path);
        }
    }
}
