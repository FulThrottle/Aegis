using System.IO;
using System.Windows;
using System.Windows.Threading;
using Aegis.Application.Abstractions.Authentication;
using Microsoft.Web.WebView2.Core;
namespace Aegis.App;
public partial class MainWindow
{
    private bool _experimentalMessengerInitializationStarted;
    private bool _experimentalMessengerUnlocked;
    private bool _experimentalMessengerUnlockInProgress;
    private int _experimentalMessengerLockVersion;
    private Aegis.Infrastructure.Messaging.Matrix.ExperimentalMessengerConfiguration? _experimentConfiguration;
    private Aegis.Application.Abstractions.Messaging.IExternalLinkPolicy ExperimentPolicy =>
        _experimentConfiguration?.Policy ?? _compositionRoot.ExternalLinkPolicy;
    private async Task CloseExperimentalMessengerAsync()
    {
        try
        {
            if (ExperimentalMessengerWebView.CoreWebView2 is not null)
                await ExperimentalMessengerWebView.CoreWebView2.Profile.ClearBrowsingDataAsync(
                    CoreWebView2BrowsingDataKinds.DiskCache | CoreWebView2BrowsingDataKinds.DownloadHistory);
        }
        catch (Exception) { }
        finally { ExperimentalMessengerWebView.Dispose(); foreach (var response in _experimentResponses) response.Dispose(); _experimentResponses.Clear(); }
    }
        private async Task UnlockExperimentalMessengerAsync()
        {
            if (_experimentalMessengerUnlocked || _experimentalMessengerUnlockInProgress)
            {
                return;
            }

            _experimentalMessengerUnlockInProgress = true;
            LockExperimentalMessenger();
            var lockVersion = _experimentalMessengerLockVersion;
            ExperimentalMessengerStatusText.Text = "Waiting for Windows Hello verification...";

            try
            {
                // WebView2 owns a native child window: a WPF blur/overlay cannot reliably cover it.
                // Flush the collapsed browser/layout before opening the native Hello dialog.
                ExperimentalMessengerWebView.UpdateLayout();
                await Dispatcher.InvokeAsync(() => { }, DispatcherPriority.Render);
                if (!ExperimentalMessengerTab.IsSelected || lockVersion != _experimentalMessengerLockVersion) return;
                var gateResult = await _compositionRoot.ProtectedActionGate.AuthenticateForProtectedActionAsync(
                    new ProtectedActionRequest("Authenticate before revealing ExperimentalMessenger conversations."));

                if (!gateResult.Succeeded || !ExperimentalMessengerTab.IsSelected || lockVersion != _experimentalMessengerLockVersion)
                {
                    return;
                }

                _experimentalMessengerUnlocked = true;
                ExperimentalMessengerWebView.Visibility = Visibility.Visible;
                ExperimentalMessengerWebView.IsHitTestVisible = true;
                ExperimentalMessengerLockOverlay.Visibility = Visibility.Collapsed;

                if (!_experimentalMessengerInitializationStarted)
                {
                    _experimentalMessengerInitializationStarted = true;
                    await InitializeExperimentalMessengerAsync();
                }
                else
                {
                    ExperimentalMessengerStatusText.Text = "ExperimentalMessenger unlocked with Windows Hello.";
                }
            }
            finally
            {
                _experimentalMessengerUnlockInProgress = false;
            }
        }

        private async void UnlockExperimentalMessenger_Click(object sender, RoutedEventArgs e) => await UnlockExperimentalMessengerAsync();

        private void LockExperimentalMessenger()
        {
            _experimentalMessengerLockVersion++;
            _experimentalMessengerUnlocked = false;
            ExperimentalMessengerWebView.IsHitTestVisible = false;
            ExperimentalMessengerWebView.Visibility = Visibility.Collapsed;
            ExperimentalMessengerLockOverlay.Visibility = Visibility.Visible;
        }

        private async Task InitializeExperimentalMessengerAsync()
        {
            try
            {
                var configurationResult = await _compositionRoot.MessengerConfigurationProvider.GetConfigurationAsync();
                if (!configurationResult.Succeeded || configurationResult.Configuration is null)
                {
                    ExperimentalMessengerStatusText.Text = configurationResult.FailureReason ?? "Element Web configuration is unavailable.";
                    return;
                }

                _experimentConfiguration = new Aegis.Infrastructure.Messaging.Matrix.ExperimentalMessengerConfiguration(
                    configurationResult.Configuration, Environment.GetEnvironmentVariable("AEGIS_SANDBOX_EXPERIMENT_ELEMENT_BASE_URI"));
                var targetUri = _experimentConfiguration.Endpoint;
                var environment = await CoreWebView2Environment.CreateAsync(
                    userDataFolder: Path.Combine(_compositionRoot.MessengerProfilePathProvider.GetUserDataFolder(), "Experiment"));
                await ExperimentalMessengerWebView.EnsureCoreWebView2Async(environment);
                var contentAccess = Aegis.Infrastructure.Messaging.Matrix.DesktopContentAccessCredential.LoadConfigured();
                if (contentAccess is null)
                {
                    ExperimentalMessengerStatusText.Text = "Немає локального дозволу десктопа. Запустіть Start-Server.cmd або налаштуйте AEGIS_DESKTOP_CONTENT_CREDENTIALS_FILE.";
                    return;
                }
                ExperimentalMessengerWebView.CoreWebView2.BasicAuthenticationRequested += (_, args) =>
                {
                    if (targetUri.Scheme == "http" && targetUri.Host == "localhost" && targetUri.Port == 18083 &&
                        Uri.TryCreate(args.Uri, UriKind.Absolute, out var requestUri) &&
                        requestUri.GetLeftPart(UriPartial.Authority) == targetUri.GetLeftPart(UriPartial.Authority))
                    {
                        args.Response.UserName = contentAccess.UserName;
                        args.Response.Password = contentAccess.Password;
                    }
                    else args.Cancel = true;
                };
                ExperimentalMessengerWebView.CoreWebView2.Settings.AreDevToolsEnabled = false;
                ExperimentalMessengerWebView.CoreWebView2.Settings.AreDefaultContextMenusEnabled = false;
                ExperimentalMessengerWebView.CoreWebView2.Settings.IsStatusBarEnabled = false;
                ExperimentalMessengerWebView.CoreWebView2.Settings.AreHostObjectsAllowed = false;
                ExperimentalMessengerWebView.CoreWebView2.Settings.IsWebMessageEnabled = false;
                ExperimentalMessengerWebView.CoreWebView2.AddWebResourceRequestedFilter(
                    targetUri.GetLeftPart(UriPartial.Authority) + "/_aegis/v1/*", CoreWebView2WebResourceContext.All);
                ExperimentalMessengerWebView.CoreWebView2.WebResourceRequested += ExperimentalElement_Request;
                ExperimentalMessengerWebView.CoreWebView2.NewWindowRequested += ExperimentalMessengerWebView_NewWindowRequested;
                ExperimentalMessengerWebView.CoreWebView2.DownloadStarting += ExperimentalMessengerWebView_DownloadStarting;
                ExperimentalMessengerStatusText.Text = $"Loading {targetUri.Host}...";
                ExperimentalMessengerWebView.CoreWebView2?.Navigate(targetUri.AbsoluteUri);
            }
            catch (Exception)
            {
                ExperimentalMessengerStatusText.Text = "Element Web could not start. Verify the WebView2 Runtime and the configured local Element endpoint.";
            }
        }

        private async void ExperimentalMessengerWebView_DownloadStarting(object? sender, CoreWebView2DownloadStartingEventArgs e)
        {
            var deferral = e.GetDeferral();
            var deferralCompleted = false;
            try
            {
                var suggestedName = Path.GetFileName(e.ResultFilePath);
                var isProtectedPackage = string.Equals(Path.GetExtension(suggestedName), ".aegis", StringComparison.OrdinalIgnoreCase);
                if (!Uri.TryCreate(e.DownloadOperation.Uri, UriKind.Absolute, out var sourceUri))
                {
                    e.Cancel = true;
                    e.Handled = true;
                    ExperimentalMessengerStatusText.Text = "Blocked a download with an invalid source.";
                    return;
                }

                // Element decrypts an encrypted Matrix attachment into a blob containing the Aegis ciphertext.
                // Blob URLs are never allowed as navigation. Admit a download only from the currently trusted page origin.
                var downloadOrigin = sourceUri;
                if (sourceUri.Scheme == "blob")
                {
                    if (sourceUri.AbsoluteUri.StartsWith("blob:null/", StringComparison.Ordinal) &&
                        (isProtectedPackage || ElementAttachmentReader.TryGetContentType(suggestedName, out _)) &&
                        ExperimentalMessengerWebView.Source is { } trustedPage &&
                        ExperimentPolicy.Evaluate(trustedPage).IsAllowedInternally)
                    {
                        // Provisional admission only: the reader must prove a child usercontent frame owns this blob.
                        downloadOrigin = trustedPage;
                    }
                    else if (!Uri.TryCreate(sourceUri.AbsoluteUri[5..], UriKind.Absolute, out var blobOrigin) ||
                        ExperimentalMessengerWebView.Source is not { } page ||
                        !ExperimentPolicy.Evaluate(page).IsAllowedInternally ||
                        !string.Equals(blobOrigin.GetLeftPart(UriPartial.Authority), page.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase))
                    { e.Cancel = true; e.Handled = true; ExperimentalMessengerStatusText.Text = "Blocked an untrusted blob download."; return; }
                    else { downloadOrigin = blobOrigin; }
                }
                if (ElementAttachmentReader.TryGetContentType(suggestedName, out var contentType) || isProtectedPackage)
                {
                    // Complete cancellation synchronously, before Hello or any attachment fetch.
                    e.Cancel = true;
                    e.Handled = true;
                    deferral.Complete();
                    deferralCompleted = true;
                    if (_attachmentOpenInProgress || !_experimentalMessengerUnlocked || !ExperimentalMessengerTab.IsSelected) return;
                    if (!ExperimentPolicy.Evaluate(downloadOrigin).IsAllowedInternally) return;
                    _attachmentOpenInProgress = true;
                    try
                    {
                        var page = ExperimentalMessengerWebView.Source;
                        if (page is null || !ExperimentPolicy.Evaluate(page).IsAllowedInternally) return;
                        var version = _experimentalMessengerLockVersion;
                        ExperimentalMessengerWebView.Visibility = Visibility.Collapsed;
                        ExperimentalMessengerLockOverlay.Visibility = Visibility.Visible;
                        await Dispatcher.InvokeAsync(() => { }, DispatcherPriority.Render);
                        if (!ExperimentalMessengerTab.IsSelected || version != _experimentalMessengerLockVersion) return;
                        try
                        {
                            if (isProtectedPackage)
                            {
                                await using var transport = await ElementAttachmentReader.ReadAsync(
                                    ExperimentalMessengerWebView.CoreWebView2, sourceUri, page,
                                    Aegis.Domain.Documents.DocumentContentType.Unknown, CancellationToken.None);
                                var bytes = new byte[checked((int)transport.ContentStream.Length)];
                                try
                                {
                                    await transport.ContentStream.ReadExactlyAsync(bytes);
                                    if (!ExperimentalMessengerTab.IsSelected || version != _experimentalMessengerLockVersion) return;
                                    await _viewModel.OpenReceivedProtectedDocumentAsync(suggestedName, default,
                                        new Aegis.Application.Abstractions.SecureFiles.ProtectedPackage(bytes));
                                }
                                finally { Array.Clear(bytes); }
                            }
                            else await _viewModel.OpenElementAttachmentAsync(suggestedName, ct =>
                                ElementAttachmentReader.ReadAsync(ExperimentalMessengerWebView.CoreWebView2, sourceUri, page,
                                    contentType, ct));
                            if (!ExperimentalMessengerTab.IsSelected || version != _experimentalMessengerLockVersion) return;
                            if (_viewModel.DocumentStatus is "Перегляд вкладення" or "Preview ready")
                            {
                                var preview = _viewModel.PagePreview is { } pages
                                    ? new AttachmentPreviewWindow(ExperimentalMessengerWebView.CoreWebView2.Environment, suggestedName, pages)
                                    : new AttachmentPreviewWindow(ExperimentalMessengerWebView.CoreWebView2.Environment, suggestedName, _viewModel.PreviewText);
                                preview.Owner = this;
                                preview.ShowDialog();
                            }
                            else
                            {
                                var detail = _viewModel.DocumentStatus switch
                                {
                                    "NotYetAvailable" or "AccessDenied" => "Сервер не дозволив доступ до цього документа. Перевірте, що вибрано вкладення, отримане від співрозмовника, та що доступ ще чинний.",
                                    "AlreadyRedeemed" => "Одну дозволену видачу ключа для цього документа вже використано.",
                                    "Expired" => "Строк доступу до документа завершився.",
                                    "Revoked" => "Доступ до документа відкликано відправником.",
                                    "TemporarilyUnavailable" => "Сервер Aegis тимчасово недоступний. Повторіть відкриття цього самого вкладення.",
                                    _ => "Документ не вдалося відкрити. Стан: " + _viewModel.DocumentStatus
                                };
                                ExperimentalMessengerStatusText.Text = detail;
                                MessageBox.Show(this, detail, "Документ не відкрито", MessageBoxButton.OK, MessageBoxImage.Information);
                            }
                        }
                        finally
                        {
                            _viewModel.ClosePreview();
                            if (_experimentalMessengerUnlocked && ExperimentalMessengerTab.IsSelected && version == _experimentalMessengerLockVersion)
                            {
                                ExperimentalMessengerWebView.Visibility = Visibility.Visible;
                                ExperimentalMessengerLockOverlay.Visibility = Visibility.Collapsed;
                            }
                        }
                    }
                    finally { _attachmentOpenInProgress = false; }
                    return;
                }
                e.Cancel = true;
                e.Handled = true;
                ExperimentalMessengerStatusText.Text = "Підтримуються лише TXT, PDF, Word, Excel та захищені .aegis.";
            }
            catch (Exception)
            {
                if (!deferralCompleted) { e.Cancel = true; e.Handled = true; }
                ExperimentalMessengerStatusText.Text = "Вкладення не вдалося відкрити безпечно.";
            }
            finally { if (!deferralCompleted) deferral.Complete(); }
        }

        private void ExperimentalMessengerWebView_NavigationStarting(object sender, CoreWebView2NavigationStartingEventArgs e)
        {
            if (!Uri.TryCreate(e.Uri, UriKind.Absolute, out var targetUri) ||
                !ExperimentPolicy.Evaluate(targetUri).IsAllowedInternally)
            {
                e.Cancel = true;
                ExperimentalMessengerStatusText.Text = "Blocked navigation outside the configured Aegis messenger endpoints.";
            }
        }

        private void ExperimentalMessengerWebView_NavigationCompleted(object sender, CoreWebView2NavigationCompletedEventArgs e)
        {
            ExperimentalMessengerStatusText.Text = e.IsSuccess
                ? "Element Web connected using the isolated Aegis profile."
                : $"Element Web navigation failed ({e.WebErrorStatus}).";
        }

        private void ExperimentalMessengerWebView_NewWindowRequested(object? sender, CoreWebView2NewWindowRequestedEventArgs e)
        {
            e.Handled = true;
            if (Uri.TryCreate(e.Uri, UriKind.Absolute, out var targetUri) &&
                ExperimentPolicy.Evaluate(targetUri).IsAllowedInternally)
            {
                ExperimentalMessengerWebView.CoreWebView2.Navigate(targetUri.AbsoluteUri);
            }
            else
            {
                ExperimentalMessengerStatusText.Text = "Blocked external popup navigation.";
            }
        }

        private void ReloadExperimentalMessenger_Click(object sender, RoutedEventArgs e)
        {
            if (_experimentalMessengerUnlocked && ExperimentalMessengerWebView.CoreWebView2 is not null)
            {
                ExperimentalMessengerWebView.Reload();
            }
        }

}
