using System.IO;
using System.IO.Pipes;
using System.Windows;
using System.Windows.Interop;
using Aegis.App;
using Aegis.Application.Abstractions.Documents;
using Microsoft.Web.WebView2.Core;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length != 2 || !long.TryParse(args[1], out var owner)) return 2;
        using var lifetime = new PreviewJob();
        using var pipe = new AnonymousPipeClientStream(PipeDirection.In, args[0]);
        var app = new System.Windows.Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        var exit = 1;
        app.Startup += async (_, _) =>
        {
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                using var content = await PreviewTransfer.ReadAsync(pipe, timeout.Token);
                var profile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "AegisSandbox", "PreviewHost", Guid.NewGuid().ToString("N"));
                var environment = await CoreWebView2Environment.CreateAsync(userDataFolder: profile);
                var window = content.Pages is { } pages
                    ? new AttachmentPreviewWindow(environment, content.Name, pages)
                    : new AttachmentPreviewWindow(environment, content.Name, content.Text);
                if (owner != 0) new WindowInteropHelper(window).Owner = new IntPtr(owner);
                // EOF means the owning client has gone away. No independent access remains.
                _ = Task.Run(() =>
                {
                    try { pipe.ReadByte(); } catch (IOException) { }
                    _ = app.Dispatcher.BeginInvoke(new Action(() => { if (window.IsVisible) window.Close(); }));
                });
                window.ShowDialog();
                exit = 0;
            }
            catch { exit = 1; }
            finally { app.Shutdown(); }
        };
        app.Run();
        // Close the process before disposing the job so descendants are terminated by OS handle cleanup.
        Environment.Exit(exit);
        return exit;
    }
}
