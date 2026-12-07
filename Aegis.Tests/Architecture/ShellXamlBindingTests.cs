using System.Xml.Linq;

namespace Aegis.Tests.Architecture;

[TestClass]
public sealed class ShellXamlBindingTests
{
    [TestMethod]
    public void Shell_ContainsOnlyMessengerAndSettingsWithoutRetiredInlinePreview()
    {
        var document = XDocument.Load(Path.Combine(ArchitectureTestFiles.RepositoryRoot, "Aegis.App", "MainWindow.xaml"));
        XNamespace presentation = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
        XNamespace x = "http://schemas.microsoft.com/winfx/2006/xaml";
        var tabs = document.Descendants(presentation + "TabItem").ToArray();

        CollectionAssert.AreEqual(
            new[] { "ExperimentalMessengerTab", "DeviceSettingsTab" },
            tabs.Select(tab => tab.Attribute(x + "Name")?.Value).ToArray(),
            "Retired document and ordinary Messenger tabs must be removed, including hidden controls.");
        Assert.IsTrue(tabs.All(tab => tab.Attribute("Visibility") is null ||
            tab.Attribute("Visibility")?.Value == "Visible"));
        Assert.IsFalse(document.Descendants(presentation + "TextBox").Any(element =>
            element.Attribute("Text")?.Value.Contains("PreviewText", StringComparison.Ordinal) == true),
            "Received documents use the memory-backed modal preview, not a retained inline viewer.");
    }

    [TestMethod]
    public void MessengerWebView_StartsHiddenWithAnOpaqueLockScreen()
    {
        var document = XDocument.Load(Path.Combine(ArchitectureTestFiles.RepositoryRoot, "Aegis.App", "MainWindow.xaml"));
        XNamespace x = "http://schemas.microsoft.com/winfx/2006/xaml";
        var browser = document.Descendants().Single(element => element.Name.LocalName == "WebView2");
        Assert.AreEqual("ExperimentalMessengerWebView", browser.Attribute(x + "Name")?.Value,
            "The shell must host exactly one Messenger browser.");
        var overlay = document.Descendants().Single(element =>
            element.Attribute(x + "Name")?.Value == "ExperimentalMessengerLockOverlay");
        Assert.AreEqual("Collapsed", browser.Attribute("Visibility")?.Value,
            "The native browser must be hidden before Hello; blur/opacity cannot protect WebView2 content.");
        Assert.AreEqual("False", browser.Attribute("IsHitTestVisible")?.Value);
        var background = overlay.Attribute("Background")?.Value;
        Assert.IsNotNull(background);
        Assert.IsTrue(background.Length == 7 && background.StartsWith('#'), "Lock screen must use an opaque RGB background.");
        Assert.IsTrue(overlay.Attribute("Visibility") is null || overlay.Attribute("Visibility")?.Value == "Visible",
            "The initial lock screen must be visible.");
    }

    [TestMethod]
    public void Messenger_OpensDocumentsInModalPreviewAndClearsPreviewState()
    {
        var source = ArchitectureTestFiles.Read(ArchitectureTestFiles.ProjectPath("Aegis.App", "MainWindow.ExperimentalMessenger.cs"));
        StringAssert.Contains(source, "new AttachmentPreviewWindow(");
        StringAssert.Contains(source, "_viewModel.PreviewText");
        StringAssert.Contains(source, "preview.ShowDialog();");
        StringAssert.Contains(source, "_viewModel.ClosePreview();");
        Assert.IsFalse(source.Contains("DocumentsTab", StringComparison.Ordinal));

        var shell = ArchitectureTestFiles.Read(ArchitectureTestFiles.ProjectPath("Aegis.App", "MainWindow.xaml.cs"));
        StringAssert.Contains(shell, "Loaded += MainWindow_Loaded;");
        StringAssert.Contains(shell, "ExperimentalMessengerTab.IsSelected = true;");
        StringAssert.Contains(shell, "await UnlockExperimentalMessengerAsync();");
        StringAssert.Contains(shell, "if (!IsLoaded) return;");
        StringAssert.Contains(shell, "if (e.Source == sender) _viewModel?.ClosePreview();");
        StringAssert.Contains(shell, "_viewModel.ClearProtectedSession();");
        StringAssert.Contains(shell, "await CloseExperimentalMessengerAsync();");
    }
}
