using Aegis.Application.Abstractions.Authentication;
using Aegis.App.Composition;
using System.IO;
using System.Windows;

namespace Aegis.App
{
    /// <summary>
    /// Interaction logic for App.xaml
    /// </summary>
    public partial class App : System.Windows.Application
    {
        private AppCompositionRoot? _compositionRoot;

        protected override async void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);

            ShutdownMode = ShutdownMode.OnExplicitShutdown;

            try
            {
                _compositionRoot = AppCompositionRoot.Create();

                var authenticationResult = await _compositionRoot.AuthenticationService.AuthenticateAsync(
                    new AuthenticationRequest("Aegis startup authentication"));

                if (!authenticationResult.Succeeded)
                {
                    WriteStartupDiagnostic(
                        $"Startup authentication did not succeed. Status: {authenticationResult.Status}. Reason: {authenticationResult.FailureReason}");
                    Shutdown(1);
                    return;
                }

                _compositionRoot.SessionState.MarkAuthenticated(DateTimeOffset.UtcNow);

                MainWindow = new MainWindow(_compositionRoot);
                ShutdownMode = ShutdownMode.OnMainWindowClose;
                MainWindow.Show();
            }
            catch (Exception ex)
            {
                WriteStartupDiagnostic(ex.ToString());
                MessageBox.Show(
                    "Aegis could not open the main window after Windows Hello. A startup diagnostic was written to the local application data folder.",
                    "Aegis startup error",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
                Shutdown(1);
            }
        }

        private static void WriteStartupDiagnostic(string message)
        {
            try
            {
                var logDirectory = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "AegisSandbox",
                    "Logs");
                Directory.CreateDirectory(logDirectory);

                var logPath = Path.Combine(logDirectory, "startup-error.log");
                File.AppendAllText(
                    logPath,
                    $"[{DateTimeOffset.Now:O}] {message}{Environment.NewLine}{Environment.NewLine}");
            }
            catch
            {
                // Startup diagnostics must never block mandatory authentication shutdown behavior.
            }
        }
    }
}
