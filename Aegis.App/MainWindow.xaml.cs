using System.Windows;
using Aegis.App.Composition;
using Aegis.Presentation.ViewModels.Shell;

namespace Aegis.App
{
    public partial class MainWindow : Window
    {
        private readonly MainShellViewModel _viewModel;
        private readonly AppCompositionRoot _compositionRoot;
        private bool _attachmentOpenInProgress;

        public MainWindow(AppCompositionRoot compositionRoot)
        {
            _compositionRoot = compositionRoot;
            InitializeComponent();

            _viewModel = new MainShellViewModel(
                compositionRoot.SessionState,
                compositionRoot.SecureDocumentService,
                compositionRoot.RecipientCertificateEnrollmentService,
                compositionRoot.LocalRecipientProfileProvider,
                compositionRoot.ReceivedAttachmentFileService,
                compositionRoot.OutboundAttachmentService,
                compositionRoot.ProtectedFileWorkflow,
                compositionRoot.DocumentTextPreviewService, compositionRoot.ProtectedActionGate, compositionRoot.DocumentPagePreviewService);
            DataContext = _viewModel;
            _viewModel.RefreshSessionStatus();
            Closed += MainWindow_Closed;
            InitializeDeviceAccess();
            Loaded += MainWindow_Loaded;
        }

        private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
        {
            ExperimentalMessengerTab.IsSelected = true;
            await UnlockExperimentalMessengerAsync();
        }

        private async void MainWindow_Closed(object? sender, EventArgs e)
        {
            _deviceAccessTimer?.Stop();
            _elementAccessIdentity = null;
            _compositionRoot.DeviceAccess.Disconnect();
            _viewModel.ClearProtectedSession();
            _compositionRoot.KmsSessionManager.Clear();
            await CloseExperimentalMessengerAsync();
        }

        private async void MainTabs_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
        {
            // The first tab is selected during InitializeComponent, before the shell is ready.
            if (!IsLoaded) return;
            if (e.Source == sender) _viewModel?.ClosePreview();
            if (e.AddedItems.Contains(DeviceSettingsTab) && _viewModel is not null)
                await RefreshDeviceAsync(false, false);
            if (e.RemovedItems.Contains(ExperimentalMessengerTab))
                LockExperimentalMessenger();
            if (e.AddedItems.Contains(ExperimentalMessengerTab))
                await UnlockExperimentalMessengerAsync();
        }
    }
}
