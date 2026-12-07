using System.IO;
using Aegis.Application.Abstractions.Documents;
using Aegis.Presentation.ViewModels.Shell;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;

namespace Aegis.App;

// Renders escaped extracted text, never executes the received document as HTML.
internal sealed class AttachmentPreviewWindow : Window
{
    private const string Address = "https://aegis-preview.invalid/document";
    private readonly WebView2 _browser = new();
    private byte[]? _html;
    private readonly List<MemoryStream> _responses = new();
    private IReadOnlyList<byte[]>? _pages;
    private bool _released;

    public AttachmentPreviewWindow(CoreWebView2Environment environment, string name,
        Aegis.Application.Abstractions.Documents.DocumentPagePreview preview) : this(environment, name, (DocumentTextBuffer?)null)
    {
        _pages = preview.Pages;
        if (_html is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(_html);
        var html = new StringBuilder("<!doctype html><meta charset=utf-8><title>PDF</title><style>body{margin:12px;background:#475569}img{display:block;width:1400px;height:auto;margin:0 auto 16px;background:white}</style>");
        for (var i=0; i<_pages.Count; i++) html.Append($"<img alt='Сторінка {i+1}' src='{Address}/page/{i}'>");
        _html = Encoding.UTF8.GetBytes(html.ToString());
        _browser.ZoomFactor = 0.55;
        var toolbar = (StackPanel)((DockPanel)Content).Children[0];
        var smaller = new Button { Content = "−", Margin = new Thickness(4), Padding = new Thickness(12) };
        var larger = new Button { Content = "+", Margin = new Thickness(4), Padding = new Thickness(12) };
        var fit = new Button { Content = "За шириною", Margin = new Thickness(4), Padding = new Thickness(12) };
        smaller.Click += (_, _) => _browser.ZoomFactor = Math.Max(0.25,_browser.ZoomFactor/1.2);
        larger.Click += (_, _) => _browser.ZoomFactor = Math.Min(3,_browser.ZoomFactor*1.2);
        fit.Click += (_, _) => _browser.ZoomFactor = Math.Clamp((_browser.ActualWidth-30)/1400,0.25,3);
        toolbar.Children.Add(smaller); toolbar.Children.Add(larger); toolbar.Children.Add(fit);
    }

    public AttachmentPreviewWindow(CoreWebView2Environment environment, string name, DocumentTextBuffer? text)
    {
        Title = "Перегляд — " + name;
        Width = 900; Height = 700; MinWidth = 520; MinHeight = 400;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var panel = new DockPanel();
        var close = new Button { Content = "Закрити перегляд і повернутися до чату", Margin = new Thickness(10), Padding = new Thickness(12) };
        close.Click += (_, _) => Close();
        var toolbar = new StackPanel { Orientation = Orientation.Horizontal };
        toolbar.Children.Add(close); DockPanel.SetDock(toolbar, Dock.Top);
        panel.Children.Add(toolbar); panel.Children.Add(_browser); Content = panel;
        try { _html = PreviewHtmlEncoder.Encode(text is null ? ReadOnlySpan<char>.Empty : text.Memory.Span); }
        finally { text?.Dispose(); }
        Loaded += async (_, _) =>
        {
            try
            {
                var options = environment.CreateCoreWebView2ControllerOptions();
                options.IsInPrivateModeEnabled = true;
                await _browser.EnsureCoreWebView2Async(environment, options);
                if (_released || _html is null) return;
                var core = _browser.CoreWebView2;
                core.Settings.IsScriptEnabled = false;
                core.Settings.AreDevToolsEnabled = false;
                core.Settings.AreDefaultContextMenusEnabled = false;
                core.Settings.AreBrowserAcceleratorKeysEnabled = false;
                core.Settings.AreHostObjectsAllowed = false;
                core.Settings.IsWebMessageEnabled = false;
                core.Settings.IsStatusBarEnabled = false;
                core.NavigationStarting += (_, e) => e.Cancel = e.Uri != Address;
                core.NewWindowRequested += (_, e) => e.Handled = true;
                core.DownloadStarting += (_, e) => { e.Cancel = true; e.Handled = true; };
                core.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All);
                core.WebResourceRequested += (_, e) =>
                {
                    if (e.Request.Uri == Address && _html is not null)
                    {
                        var response = new MemoryStream(_html, writable: false);
                        _responses.Add(response);
                        e.Response = environment.CreateWebResourceResponse(response, 200, "OK",
                            "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'none'");
                    }
                    else if (_pages is not null && e.Request.Uri.StartsWith(Address + "/page/", StringComparison.Ordinal) &&
                        int.TryParse(e.Request.Uri[(Address.Length + 6)..], out var index) && index >= 0 && index < _pages.Count)
                    {
                        var response = new MemoryStream(_pages[index], writable: false);
                        _responses.Add(response);
                        e.Response = environment.CreateWebResourceResponse(response,200,"OK","Content-Type: image/png\r\nCache-Control: no-store");
                    }
                    else e.Response = environment.CreateWebResourceResponse(null, 403, "Blocked", "Cache-Control: no-store");
                };
                core.Navigate(Address);
            }
            catch (Exception) { ReleasePreview(); Content = new TextBlock { Text = "Перегляд не вдалося запустити. Закрийте це вікно та повторіть відкриття.", Margin = new Thickness(20), TextWrapping = TextWrapping.Wrap }; }
        };
        Closed += (_, _) => ReleasePreview();
    }

    private void ReleasePreview()
    {
        if (_released) return;
        _released = true;
        try { _browser.Dispose(); }
        finally
        {
            foreach (var response in _responses) response.Dispose();
            _responses.Clear();
            if (_pages is not null) foreach (var page in _pages) Array.Clear(page);
            _pages = null;
            if (_html is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(_html);
            _html = null;
        }
    }
}
