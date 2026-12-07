using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Threading;
using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Application.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;
using Microsoft.Web.WebView2.Core;

namespace Aegis.App;

public partial class MainWindow
{
    private readonly List<MemoryStream> _experimentResponses = new();
    private bool _experimentRequestBusy;
    private static readonly JsonSerializerOptions ElementJson = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private sealed record ElementDescriptor(string DocumentId, string GrantReference, string PolicyDigest,
        string RegistrationContextDigest, string? PackageDigest)
    {
        public SecurePackageDescriptor ToDescriptor() => new(new DocumentId(DocumentId), new GrantReference(GrantReference),
            new PolicyDigest(PolicyDigest), new RegistrationContextDigest(RegistrationContextDigest), PackageDigest);
        public static ElementDescriptor From(SecurePackageDescriptor d) => new(d.DocumentId.Value, d.GrantReference.Value,
            d.PolicyDigest.Value, d.RegistrationContextDigest.Value, d.PackageDigest);
    }
    private sealed record ElementRequest(string Action, string SenderId, string? RecipientId, string? FileName,
        int JoinedMembers, int InvitedMembers, bool Encrypted, int TtlMinutes, bool OneOpen,
        string OperationId, ElementDescriptor? Descriptor, string? EventId);

    // Narrow same-origin resource protocol for our explicit experimental Element build.
    // No listener port, generic native object, token, key or local-file API is exposed.
    private async void ExperimentalElement_Request(object? sender, CoreWebView2WebResourceRequestedEventArgs e)
    {
        if (_experimentConfiguration is not { } configuration ||
            !e.Request.Uri.StartsWith(configuration.Endpoint.GetLeftPart(UriPartial.Authority) + "/_aegis/v1/", StringComparison.Ordinal)) return;
        var deferral = e.GetDeferral();
        var ownsSlot = false;
        var version = _experimentalMessengerLockVersion;
        try
        {
            var endpoint = _experimentConfiguration?.Endpoint;
            var headers = e.Request.Headers;
            if (endpoint is null || !_experimentalMessengerUnlocked || !ExperimentalMessengerTab.IsSelected ||
                ExperimentalMessengerWebView.Source is not { } page ||
                page.GetLeftPart(UriPartial.Authority) != endpoint.GetLeftPart(UriPartial.Authority) ||
                (e.Request.Uri != new Uri(endpoint, "/_aegis/v1/document").AbsoluteUri &&
                 e.Request.Uri != new Uri(endpoint, "/_aegis/v1/identity").AbsoluteUri) ||
                e.Request.Method != "POST" || (e.ResourceContext != CoreWebView2WebResourceContext.Fetch && e.ResourceContext != CoreWebView2WebResourceContext.XmlHttpRequest) ||
                !headers.Contains("Origin") || headers.GetHeader("Origin") != endpoint.GetLeftPart(UriPartial.Authority) ||
                !headers.Contains("Referer") || !Uri.TryCreate(headers.GetHeader("Referer"), UriKind.Absolute, out var referer) ||
                referer.GetLeftPart(UriPartial.Path) != endpoint.GetLeftPart(UriPartial.Path) ||
                !headers.Contains("X-Aegis-Metadata") || headers.GetHeader("X-Aegis-Metadata").Length > 8192)
            { ElementResponse(e, 403, new { code = "untrusted_context", error = "Не вдалося підтвердити захищене з’єднання з Aegis. Оновіть експериментальний месенджер." }); return; }
            if (_experimentRequestBusy || _attachmentOpenInProgress)
            { ElementResponse(e, 409, new { error = "Завершіть поточну операцію." }); return; }
            _experimentRequestBusy = true; ownsSlot = true;
            if (e.Request.Uri == new Uri(endpoint, "/_aegis/v1/identity").AbsoluteUri)
            { await ReceiveElementIdentityAsync(e); return; }
            if (_deviceDisconnected)
            { ElementResponse(e, 403, new { error = "Aegis disconnected. Connect in Settings before a protected operation." }); return; }
            var request = JsonSerializer.Deserialize<ElementRequest>(Uri.UnescapeDataString(headers.GetHeader("X-Aegis-Metadata")), ElementJson);
            if (!_compositionRoot.KmsSessionManager.HasActiveSession)
                _ = await _compositionRoot.KmsSessionManager.GetAccessTokenAsync();
            if (request is null || !Guid.TryParse(request.OperationId, out _) ||
                !_compositionRoot.KmsSessionManager.HasActiveSession ||
                request.SenderId != _compositionRoot.KmsSessionManager.AccountId ||
                _compositionRoot.ProtectedFileWorkflow is not { } workflow)
            { ElementResponse(e, 403, new { error = "Відкрийте «Налаштування»: створіть ключ пристрою та дочекайтеся схвалення адміністратора для цього акаунта Element." }); return; }
            var operation = new OperationId(request.OperationId);
            if (request.Action == "prepare")
            {
                using var input = new MemoryStream();
                var buffer = new byte[65536];
                try
                {
                    if (e.Request.Content is null) throw new InvalidDataException();
                    int count;
                    while ((count = await e.Request.Content.ReadAsync(buffer)) > 0)
                    {
                        if (input.Length + count > ElementProtectedDocumentService.MaximumSourceBytes) throw new InvalidDataException();
                        input.Write(buffer, 0, count);
                    }
                    input.Position = 0;
                    ExperimentalMessengerWebView.Visibility = Visibility.Collapsed;
                    ExperimentalMessengerLockOverlay.Visibility = Visibility.Visible;
                    await Dispatcher.InvokeAsync(() => { }, DispatcherPriority.Render);
                    if (version != _experimentalMessengerLockVersion || !ExperimentalMessengerTab.IsSelected) throw new InvalidOperationException();
                    var service = new ElementProtectedDocumentService(workflow, _compositionRoot.KmsSessionManager);
                    var result = await service.PrepareAsync(input, request.FileName ?? "", request.SenderId,
                        request.RecipientId ?? "", request.JoinedMembers, request.InvitedMembers, request.Encrypted,
                        request.TtlMinutes, request.OneOpen, operation);
                    if (version != _experimentalMessengerLockVersion || !ExperimentalMessengerTab.IsSelected) throw new InvalidOperationException();
                    if (result.Status != PrepareProtectedDocumentStatus.PendingDelivery || result.Package is null || result.Descriptor is null)
                    { ElementResponse(e, 422, new { error = result.FailureReason ?? "Захищений документ не підготовлено." }); return; }
                    var metadata = Uri.EscapeDataString(JsonSerializer.Serialize(ElementDescriptor.From(result.Descriptor), ElementJson));
                    ElementBytes(e, 200, result.Package.Content, "application/octet-stream", "X-Aegis-Document: " + metadata + "\r\n");
                }
                finally
                {
                    Array.Clear(buffer);
                    if (input.TryGetBuffer(out var bytes)) Array.Clear(bytes.Array!, bytes.Offset, bytes.Count);
                }
            }
            else if (request.Descriptor is not null)
            {
                var descriptor = request.Descriptor.ToDescriptor();
                if (request.Action == "status")
                {
                    var status = await workflow.ReadStatusAsync(descriptor);
                    ElementResponse(e, status is null ? 404 : 200, (object?)status ?? new { error = "Стан недоступний." });
                }
                else if (request.Action == "confirm" && request.EventId is { Length: > 1 and <= 255 } eventId && eventId.StartsWith('$'))
                {
                    var result = await workflow.ConfirmElementDeliveryAsync(descriptor, eventId, operation);
                    ElementResponse(e, result.Succeeded ? 200 : 409, new { succeeded = result.Succeeded, error = result.Succeeded ? null : "Повідомлення надіслано, але підтвердження KMS потребує повторення." });
                }
                else if (request.Action == "revoke")
                {
                    ExperimentalMessengerWebView.Visibility = Visibility.Collapsed;
                    ExperimentalMessengerLockOverlay.Visibility = Visibility.Visible;
                    await Dispatcher.InvokeAsync(() => { }, DispatcherPriority.Render);
                    var gate = await _compositionRoot.ProtectedActionGate.AuthenticateForProtectedActionAsync(new ProtectedActionRequest("Confirm protected document revocation."));
                    if (!gate.Succeeded || version != _experimentalMessengerLockVersion || !ExperimentalMessengerTab.IsSelected) throw new InvalidOperationException();
                    var result = await workflow.UpdateDeliveryAsync(descriptor, "revoke", operation);
                    ElementResponse(e, result.Succeeded ? 200 : 409, new { succeeded = result.Succeeded, error = result.Succeeded ? null : "Відкликання не підтверджено." });
                }
                else ElementResponse(e, 400, new { error = "Непідтримувана операція." });
            }
            else ElementResponse(e, 400, new { error = "Немає ідентифікатора документа." });
        }
        catch (Exception) { ElementResponse(e, 400, new { error = "Операцію не виконано. Вихідний файл не надіслано." }); }
        finally
        {
            if (ownsSlot)
            {
                _experimentRequestBusy = false;
                if (_experimentalMessengerUnlocked && ExperimentalMessengerTab.IsSelected && version == _experimentalMessengerLockVersion)
                {
                    ExperimentalMessengerWebView.Visibility = Visibility.Visible;
                    ExperimentalMessengerLockOverlay.Visibility = Visibility.Collapsed;
                }
            }
            deferral.Complete();
        }
    }
    private void ElementResponse(CoreWebView2WebResourceRequestedEventArgs e, int status, object value) =>
        ElementBytes(e, status, JsonSerializer.SerializeToUtf8Bytes(value, ElementJson), "application/json");
    private void ElementBytes(CoreWebView2WebResourceRequestedEventArgs e, int status, byte[] bytes, string type, string extra = "")
    {
        // Responses contain ciphertext or non-secret status only. Bound retained COM response streams.
        while (_experimentResponses.Count >= 4) { _experimentResponses[0].Dispose(); _experimentResponses.RemoveAt(0); }
        var stream = new MemoryStream(bytes, writable: false); _experimentResponses.Add(stream);
        e.Response = ExperimentalMessengerWebView.CoreWebView2.Environment.CreateWebResourceResponse(stream, status, "Aegis",
            "Content-Type: " + type + "\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n" + extra);
    }
}
