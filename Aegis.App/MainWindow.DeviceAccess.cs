using System.IO;
using System.Text.Json;
using Aegis.Application.Abstractions.Authentication;
using Microsoft.Web.WebView2.Core;
using System.Windows;
using System.Windows.Threading;
namespace Aegis.App;
public partial class MainWindow
{
    private DispatcherTimer? _deviceAccessTimer;
    private DeviceAccessIdentity? _elementAccessIdentity;
    private sealed record ElementIdentity(string? AccountId, string? AccessToken);
    private async Task ReceiveElementIdentityAsync(CoreWebView2WebResourceRequestedEventArgs e)
    {
        using var bytes = new MemoryStream();
        var buffer = new byte[4096];
        ElementIdentity? identity;
        try
        {
            if (e.Request.Content is null) throw new InvalidDataException();
            int count;
            while ((count = await e.Request.Content.ReadAsync(buffer)) > 0)
            {
                if (bytes.Length + count > 16384) throw new InvalidDataException();
                bytes.Write(buffer, 0, count);
            }
            identity = JsonSerializer.Deserialize<ElementIdentity>(bytes.GetBuffer().AsSpan(0, (int)bytes.Length), ElementJson);
        }
        finally { Array.Clear(buffer); if (bytes.TryGetBuffer(out var contents)) Array.Clear(contents.Array!); }
        if (identity is null || (identity.AccountId is null) != (identity.AccessToken is null) ||
            identity.AccountId is { } account && (account.Length is < 3 or > 128 || !account.StartsWith('@') || !account.Contains(':') || account.Any(char.IsWhiteSpace)) ||
            identity.AccessToken is { } token && (string.IsNullOrWhiteSpace(token) || token.Length > 8192 || token.Any(char.IsControl)))
            throw new InvalidDataException();
        var next = identity.AccountId is null ? null : new DeviceAccessIdentity(identity.AccountId, identity.AccessToken!);
        if (_elementAccessIdentity != next)
        {
            var accountChanged = _elementAccessIdentity?.AccountId != next?.AccountId;
            _elementAccessIdentity = next;
            _compositionRoot.DeviceAccess.SetIdentity(next);
            _viewModel.ClearProtectedSession();
            if (accountChanged) _deviceDisconnected = false;
            _deviceAutoConnect = next is not null && !_deviceDisconnected;
            DeviceAccountText.Text = next is null ? "Обліковий запис: увійдіть в Element" : "Обліковий запис: " + next.AccountId;
            DeviceAccessStatusText.Text = next is null ? "Aegis не підключено. Увійдіть в експериментальний месенджер." : "Обліковий запис отримано. Відкрийте налаштування доступу Aegis.";
        }
        // Only a non-secret acknowledgement returns to Element; no session/key material.
        ElementResponse(e, 200, new { accepted = true });
        if (next is not null && !_deviceDisconnected)
            _ = Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(async () => await RefreshDeviceAsync(false, false)));
    }
    private bool _deviceAccessBusy;
    private bool _deviceAutoConnect;
    private bool _deviceDisconnected;
    private void InitializeDeviceAccess()
    {
        _deviceAccessTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(15) };
        _deviceAccessTimer.Tick += async (_, _) => { if (DeviceSettingsTab.IsSelected) await RefreshDeviceAsync(false, false); };
        _deviceAccessTimer.Start();
    }
    private async void CreateDeviceKey_Click(object sender, RoutedEventArgs e)
    { _deviceDisconnected = false; await RefreshDeviceAsync(true, true); }
    private async void RefreshDeviceAccess_Click(object sender, RoutedEventArgs e)
    { _deviceDisconnected = false; await RefreshDeviceAsync(false, true); }
    private void DisconnectDeviceAccess_Click(object sender, RoutedEventArgs e)
    {
        _deviceDisconnected = true; _deviceAutoConnect = false;
        _compositionRoot.DeviceAccess.Disconnect();
        _compositionRoot.KmsSessionManager.Clear(); _viewModel.ClearProtectedSession();
        DeviceAccessStatusText.Text = "Сеанс Aegis завершено. Для входу натисніть «Перевірити / підключитись».";
    }
    private async Task RefreshDeviceAsync(bool create, bool connect)
    {
        if (_deviceAccessBusy || (_deviceDisconnected && !create && !connect)) return;
        if (create || connect) _compositionRoot.DeviceAccess.SetIdentity(_elementAccessIdentity);
        _deviceAccessBusy = true;
        CreateDeviceKeyButton.IsEnabled = RefreshDeviceAccessButton.IsEnabled = false;
        try
        {
            var state = await _compositionRoot.DeviceAccess.UpdateAsync(create, connect);
            if (_deviceDisconnected) return;
            if (state.State == "Pending") _deviceAutoConnect = true;
            if (state.State == "Approved" && _deviceAutoConnect &&
                (DeviceSettingsTab.IsSelected || ExperimentalMessengerTab.IsSelected && _experimentalMessengerUnlocked))
            {
                _deviceAutoConnect = false;
                var version = _experimentalMessengerLockVersion;
                var conceal = ExperimentalMessengerTab.IsSelected && _experimentalMessengerUnlocked;
                if (conceal)
                {
                    ExperimentalMessengerWebView.Visibility = Visibility.Collapsed;
                    ExperimentalMessengerLockOverlay.Visibility = Visibility.Visible;
                    await Dispatcher.InvokeAsync(() => { }, DispatcherPriority.Render);
                }
                try
                {
                    if (!conceal || version == _experimentalMessengerLockVersion && ExperimentalMessengerTab.IsSelected)
                        state = await _compositionRoot.DeviceAccess.UpdateAsync(false, true);
                }
                finally
                {
                    if (conceal && version == _experimentalMessengerLockVersion && ExperimentalMessengerTab.IsSelected && _experimentalMessengerUnlocked)
                    {
                        ExperimentalMessengerWebView.Visibility = Visibility.Visible;
                        ExperimentalMessengerLockOverlay.Visibility = Visibility.Collapsed;
                    }
                }
            }
            DeviceHostnameText.Text = "Пристрій: " + state.Hostname;
            DeviceAccessStatusText.Text = Aegis.Presentation.ViewModels.Shell.DeviceAccessStatusText.Describe(state.State);
        }
        finally { _deviceAccessBusy = false; CreateDeviceKeyButton.IsEnabled = RefreshDeviceAccessButton.IsEnabled = true; }
    }
}
