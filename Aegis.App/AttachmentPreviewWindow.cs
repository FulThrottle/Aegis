using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Windows;
using System.Windows.Interop;
using Aegis.Application.Abstractions.Documents;
using Microsoft.Web.WebView2.Core;

namespace Aegis.App;

// Modal lifetime owner only. No plaintext is passed to WebView2 in the messenger process.
internal sealed class AttachmentPreviewWindow : Window
{
    private DocumentTextBuffer? _text;
    private DocumentPagePreview? _pages;
    private Process? _worker;
    private AnonymousPipeServerStream? _pipe;
    private readonly CancellationTokenSource _closed = new();
    private bool _released;

    public AttachmentPreviewWindow(CoreWebView2Environment environment, string name, DocumentPagePreview pages)
        : this(environment, name, (DocumentTextBuffer?)null) => _pages = pages;

    public AttachmentPreviewWindow(CoreWebView2Environment environment, string name, DocumentTextBuffer? text)
    {
        _text = text;
        Title = "Підготовка перегляду";
        Width = 1; Height = 1; Opacity = 0; ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Loaded += async (_, _) =>
        {
            try
            {
                var executable = Path.Combine(AppContext.BaseDirectory, "PreviewHost", "Aegis.PreviewHost.exe");
                if (!File.Exists(executable)) throw new FileNotFoundException("Preview host is missing.");
                _pipe = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable);
                var start = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true };
                start.ArgumentList.Add(_pipe.GetClientHandleAsString());
                start.ArgumentList.Add(new WindowInteropHelper(this).Handle.ToInt64().ToString(System.Globalization.CultureInfo.InvariantCulture));
                _worker = Process.Start(start) ?? throw new IOException("Preview process could not start.");
                _pipe.DisposeLocalCopyOfClientHandle();
                using var sending = CancellationTokenSource.CreateLinkedTokenSource(_closed.Token);
                sending.CancelAfter(TimeSpan.FromSeconds(30));
                try { await PreviewTransfer.WriteAsync(_pipe, name, _text, _pages, sending.Token); }
                finally { _text?.Dispose(); _text = null; _pages?.Dispose(); _pages = null; }
                await _worker.WaitForExitAsync(_closed.Token);
                if (_worker.ExitCode != 0) throw new IOException("Preview process failed.");
            }
            catch (Exception)
            {
                if (!_released) MessageBox.Show(Owner, "Перегляд не вдалося запустити. Спробуйте відкрити документ повторно.",
                    "Перегляд документа", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            finally { if (!_released) Close(); }
        };
        Closed += (_, _) => Release();
    }

    private void Release()
    {
        if (_released) return;
        _released = true;
        _closed.Cancel();
        _pipe?.Dispose(); _pipe = null;
        _text?.Dispose(); _text = null;
        _pages?.Dispose(); _pages = null;
        try { if (_worker is { HasExited: false }) _worker.Kill(entireProcessTree: true); }
        catch (InvalidOperationException) { }
        finally { _worker?.Dispose(); _worker = null; }
    }
}
