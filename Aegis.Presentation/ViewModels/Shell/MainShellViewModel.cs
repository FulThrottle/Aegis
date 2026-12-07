using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text;
using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Application.Abstractions.Messaging;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.Messaging;
using Aegis.Domain.SecureFiles;

namespace Aegis.Presentation.ViewModels.Shell;

public sealed class MainShellViewModel : INotifyPropertyChanged
{
    private readonly ISessionState _sessionState;
    private readonly ISecureDocumentService _secureDocumentService;
    private readonly IRecipientCertificateEnrollmentService? _certificateEnrollmentService;
    private readonly ILocalRecipientProfileProvider? _localRecipientProfileProvider;
    private readonly IReceivedAttachmentFileService? _receivedAttachmentFileService;
    private readonly IOutboundAttachmentService? _outboundAttachmentService;
    private readonly IProtectedFileWorkflow? _protectedFileWorkflow;
    private readonly IDocumentTextPreviewService? _documentTextPreviewService;
    private readonly IProtectedActionGate? _attachmentGate;
    private readonly IDocumentPagePreviewService? _pagePreviewService;
    public DocumentPagePreview? PagePreview { get; private set; }
    private string _documentStatus = "Idle";
    private string _selectedDocumentName = "No document selected";
    private DocumentTextBuffer? _previewText;
    private string _lastOperation = "Ready";
    private string _recipientId = string.Empty;
    private string _certificateThumbprint = string.Empty;
    private string _certificateFingerprint = "Inspect a certificate before enrollment.";
    private string _certificateEnrollmentStatus = "Not inspected";
    private bool _isCertificateFingerprintConfirmed;
    private string _localRecipientId = string.Empty;
    private string _localCertificateThumbprint = string.Empty;
    private string _localProfileStatus = "Not configured";
    private string _outboundAttachmentStatus = "Not prepared";
    private string _protectedRecipientId = string.Empty;
    private int _previewVersion;
    private PreviewLifetime? _previewLifetime;
    private sealed class PreviewLifetime(CancellationToken token) : IDisposable
    {
        private readonly CancellationTokenSource _source = CancellationTokenSource.CreateLinkedTokenSource(token);
        private bool _disposed;
        public CancellationToken Token => _source.Token;
        public void Cancel() { if (!_disposed) _source.Cancel(); }
        public void Dispose() { if (_disposed) return; _disposed = true; _source.Dispose(); }
    }
    private SecurePackageDescriptor? _pendingDescriptor;
    private string? _stagedPath;
    private string? _retryPackagePath;
    private OperationId? _openOperation;
    private DateTimeOffset _openAttemptAt;
    private readonly Dictionary<string, OperationId> _deliveryOperations = new();
    public int ProtectedTtlMinutes { get; set; } = 15;
    public bool ProtectedOneOpen { get; set; } = true;
    public string? StagedPath { get => _stagedPath; private set => SetField(ref _stagedPath, value); }
    public void ClosePreview() { _previewVersion++; _previewLifetime?.Cancel(); _previewLifetime = null; PagePreview?.Dispose(); PagePreview = null; PreviewText = null; SelectedDocumentName = "Перегляд закрито"; }
    public void ClearProtectedSession() { ClosePreview(); _pendingDescriptor = null; StagedPath = null; _openOperation = null; _retryPackagePath = null; _deliveryOperations.Clear(); }
    public async Task RecoverDeliveryAsync(string packagePath, CancellationToken cancellationToken = default)
    {
        if (_protectedFileWorkflow is null) return;
        var descriptor = await _protectedFileWorkflow.RecoverDeliveryAsync(packagePath, cancellationToken);
        if (descriptor is null) { DocumentStatus = "Некоректний захищений файл"; return; }
        _pendingDescriptor = descriptor; StagedPath = packagePath; _deliveryOperations.Clear();
        await UpdateDeliveryAsync("status", cancellationToken);
    }
    public async Task UpdateDeliveryAsync(string action, CancellationToken cancellationToken = default)
    {
        if (_pendingDescriptor is null || _protectedFileWorkflow is null) return;
        if (action == "status")
        {
            var status = await _protectedFileWorkflow.ReadStatusAsync(_pendingDescriptor, cancellationToken);
            DocumentStatus = status?.State ?? "Стан недоступний";
            LastOperation = status is null ? "Перевірте підключення і права доступу." : $"Доставка: {status.DeliveryState}; строк доступу: {status.ExpiresAt.LocalDateTime:g}";
            return;
        }
        if (!_deliveryOperations.TryGetValue(action, out var operation))
            _deliveryOperations[action] = operation = new OperationId(Guid.NewGuid().ToString("D"));
        var result = await _protectedFileWorkflow.UpdateDeliveryAsync(_pendingDescriptor, action, operation, cancellationToken);
        DocumentStatus = result.Status.ToString();
        LastOperation = result.Succeeded ? "Стан документа оновлено: " + action : result.FailureReason ?? "Не вдалося оновити стан.";
    }
    private string? _inspectedRecipientId;
    private string? _inspectedThumbprint;

    public MainShellViewModel(
        ISessionState sessionState,
        ISecureDocumentService secureDocumentService,
        IRecipientCertificateEnrollmentService? certificateEnrollmentService = null,
        ILocalRecipientProfileProvider? localRecipientProfileProvider = null,
        IReceivedAttachmentFileService? receivedAttachmentFileService = null,
        IOutboundAttachmentService? outboundAttachmentService = null,
        IProtectedFileWorkflow? protectedFileWorkflow = null,
        IDocumentTextPreviewService? documentTextPreviewService = null,
        IProtectedActionGate? attachmentGate = null, IDocumentPagePreviewService? pagePreviewService = null)
    {
        _sessionState = sessionState;
        _secureDocumentService = secureDocumentService;
        _certificateEnrollmentService = certificateEnrollmentService;
        _localRecipientProfileProvider = localRecipientProfileProvider;
        _receivedAttachmentFileService = receivedAttachmentFileService;
        _outboundAttachmentService = outboundAttachmentService;
        _protectedFileWorkflow = protectedFileWorkflow;
        _documentTextPreviewService = documentTextPreviewService;
        _attachmentGate = attachmentGate;
        _pagePreviewService = pagePreviewService;

        ModuleStatuses =
        [
            new("Startup authentication", "Active", "Windows Hello gates the main window."),
            new("Protected action gate", "Active", "Secure open calls Windows Hello again."),
            new("AES-256-GCM crypto", "Active", "Encryption and decryption are wired through application contracts."),
            new("Recipient keys", "Active", "Recipient RSA private keys stay in current-user DPAPI storage."),
            new("Key material protection", "Active", "Windows Hello re-auth gates DPAPI protection."),
            new("TXT secure preview", "Active", "Plain text files can run through prepare/open preview."),
            new("Messenger", "Active", "Element Web is hosted in an isolated WebView2 profile with restricted navigation."),
            new("PDF/DOCX/XLSX preview", "Active", "Bounded text extraction without Office or plaintext temporary files.")
        ];
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public ObservableCollection<ModuleStatusItem> ModuleStatuses { get; }

    public string SessionStatus =>
        _sessionState.IsAuthenticated && _sessionState.AuthenticatedAt is { } authenticatedAt
            ? $"Authenticated at {authenticatedAt.LocalDateTime:g}"
            : "Not authenticated";

    public string DocumentStatus
    {
        get => _documentStatus;
        private set => SetField(ref _documentStatus, value);
    }

    public string SelectedDocumentName
    {
        get => _selectedDocumentName;
        private set => SetField(ref _selectedDocumentName, value);
    }

    public DocumentTextBuffer? PreviewText
    {
        get => _previewText;
        private set
        {
            if (ReferenceEquals(_previewText, value)) return;
            _previewText?.Dispose();
            SetField(ref _previewText, value);
        }
    }

    public string LastOperation
    {
        get => _lastOperation;
        private set => SetField(ref _lastOperation, value);
    }

    public string RecipientId { get => _recipientId; set { SetField(ref _recipientId, value); InvalidateCertificateInspection(); } }
    public string CertificateThumbprint { get => _certificateThumbprint; set { SetField(ref _certificateThumbprint, value); InvalidateCertificateInspection(); } }
    public string CertificateFingerprint { get => _certificateFingerprint; private set => SetField(ref _certificateFingerprint, value); }
    public string CertificateEnrollmentStatus { get => _certificateEnrollmentStatus; private set => SetField(ref _certificateEnrollmentStatus, value); }
    public bool IsCertificateFingerprintConfirmed { get => _isCertificateFingerprintConfirmed; set => SetField(ref _isCertificateFingerprintConfirmed, value); }
    public string LocalRecipientId { get => _localRecipientId; set => SetField(ref _localRecipientId, value); }
    public string LocalCertificateThumbprint { get => _localCertificateThumbprint; set => SetField(ref _localCertificateThumbprint, value); }
    public string LocalProfileStatus { get => _localProfileStatus; private set => SetField(ref _localProfileStatus, value); }
    public string OutboundAttachmentStatus { get => _outboundAttachmentStatus; private set => SetField(ref _outboundAttachmentStatus, value); }
    public string ProtectedRecipientId { get => _protectedRecipientId; set => SetField(ref _protectedRecipientId, value); }

    public async Task SendProtectedDocumentAsync(string sourcePath, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePath);
        if (_protectedFileWorkflow is null)
        {
            DocumentStatus = "KMS unavailable";
            LastOperation = "Configure the Aegis KMS endpoint before sending protected files.";
            return;
        }

        if (string.IsNullOrWhiteSpace(ProtectedRecipientId))
        {
            DocumentStatus = "Recipient required";
            LastOperation = "Enter the recipient account ID shown in Element.";
            return;
        }

        SelectedDocumentName = Path.GetFileName(sourcePath);
        PreviewText = null;
        DocumentStatus = "Preparing protected file";
        LastOperation = "Windows Hello confirmation and KMS registration are required.";
        if (ProtectedTtlMinutes is < 1 or > 1440) { DocumentStatus = "TTL: 1–1440 хвилин"; return; }
        var policy = new DocumentAccessPolicy(oneOpen: ProtectedOneOpen, timeToLive: TimeSpan.FromMinutes(ProtectedTtlMinutes));
        var result = await _protectedFileWorkflow.SendAsync(sourcePath, ProtectedRecipientId.Trim(), policy,
            new OperationId(Guid.NewGuid().ToString("D")), cancellationToken);

        _pendingDescriptor = result.Descriptor;
        StagedPath = result.StagedPath;
        _deliveryOperations.Clear();
        DocumentStatus = result.Status.ToString();
        LastOperation = result.Status == PrepareProtectedDocumentStatus.PendingDelivery
            ? "Encrypted .aegis file is staged in the protected exchange cache. Attach it in Element; plaintext was not staged."
            : result.Succeeded
                ? "Protected document delivery was confirmed."
                : result.FailureReason ?? "Protected document preparation failed.";
    }

    public async Task OpenReceivedProtectedDocumentAsync(string? packagePath, CancellationToken cancellationToken = default, ProtectedPackage? package = null)
    {
        if (string.IsNullOrWhiteSpace(packagePath))
        {
            DocumentStatus = "Немає отриманих документів";
            LastOperation = "Спочатку відкрийте захищене вкладення в чаті Element.";
            return;
        }
        if (_protectedFileWorkflow is null)
        {
            DocumentStatus = "KMS unavailable";
            LastOperation = "Configure and activate the Aegis KMS session before opening protected files.";
            return;
        }

        ClosePreview();
        using var lifetime = new PreviewLifetime(cancellationToken);
        _previewLifetime = lifetime;
        cancellationToken = lifetime.Token;
        var previewVersion = _previewVersion;
        SelectedDocumentName = Path.GetFileName(packagePath);
        PreviewText = null;
        DocumentStatus = "Authorizing protected open";
        LastOperation = "Windows Hello confirmation and KMS authorization are required.";
        if (_retryPackagePath != packagePath || _openOperation is null || DateTimeOffset.UtcNow - _openAttemptAt > TimeSpan.FromSeconds(60))
        {
            _retryPackagePath = packagePath;
            _openOperation = new OperationId(Guid.NewGuid().ToString("D"));
            _openAttemptAt = DateTimeOffset.UtcNow;
        }
        var result = package is null
            ? await _protectedFileWorkflow.OpenAsync(packagePath, _openOperation.Value, cancellationToken)
            : await _protectedFileWorkflow.OpenPackageAsync(new(package, _openOperation.Value), cancellationToken);
        if (!result.Succeeded || result.PreviewSession is null)
        {
            DocumentStatus = result.Status.ToString();
            LastOperation = result.FailureReason ?? "Protected document open was denied.";
            return;
        }

        _openOperation = null;
        await using var session = result.PreviewSession;
        if (previewVersion != _previewVersion) return;
        if (_documentTextPreviewService is null)
        {
            DocumentStatus = "Перегляд недоступний";
            LastOperation = "Сервіс безпечного перегляду не налаштовано.";
            return;
        }
        using var preview = await _documentTextPreviewService.CreateAsync(session, cancellationToken);
        if (!preview.Succeeded)
        {
            DocumentStatus = "Помилка перегляду";
            LastOperation = preview.FailureReason ?? "Документ не вдалося відобразити.";
            return;
        }
        if (previewVersion != _previewVersion) return;
        PreviewText = preview.DetachText();
        DocumentStatus = "Preview ready";
        LastOperation = $"Захищений {FormatLabel(session.ContentType)} відкрито у memory-first перегляді.";
    }

    public async Task OpenElementAttachmentAsync(string name,
        Func<CancellationToken, Task<DocumentPreviewSession>> loadInMemory,
        CancellationToken cancellationToken = default)
    {
        ClosePreview();
        using var lifetime = new PreviewLifetime(cancellationToken);
        _previewLifetime = lifetime;
        cancellationToken = lifetime.Token;
        var version = _previewVersion;
        if (_attachmentGate is null || _documentTextPreviewService is null) return;
        DocumentStatus = "Перевірка Windows Hello";
        try
        {
            var allowed = await _attachmentGate.AuthenticateForProtectedActionAsync(
                new ProtectedActionRequest("Підтвердьте відкриття вкладення Element."), cancellationToken);
            if (!allowed.Succeeded || version != _previewVersion) return;
            await using var session = await loadInMemory(cancellationToken);
            if (version != _previewVersion) return;
            if (session.ContentType == DocumentContentType.Pdf && _pagePreviewService is not null)
            {
                var pages = await _pagePreviewService.RenderPdfAsync(session, cancellationToken);
                if (version != _previewVersion) { pages.Dispose(); return; }
                PagePreview = pages;
                SelectedDocumentName = name;
                DocumentStatus = "Перегляд вкладення";
                LastOperation = "PDF відкрито зі збереженням вигляду сторінок у пам’яті.";
                return;
            }
            using var preview = await _documentTextPreviewService.CreateAsync(session, cancellationToken);
            if (version != _previewVersion) return;
            SelectedDocumentName = name;
            PreviewText = preview.Succeeded ? preview.DetachText() : null;
            DocumentStatus = preview.Succeeded ? "Перегляд вкладення" : "Помилка перегляду";
            LastOperation = preview.Succeeded
                ? "Вкладення Element відкрито після Hello. Політика KMS застосовується лише до .aegis."
                : preview.FailureReason ?? "Файл не вдалося відобразити.";
        }
        catch (Exception)
        {
            if (version != _previewVersion) return;
            DocumentStatus = "Вкладення не відкрито";
            LastOperation = "Не вдалося прочитати вкладення в пам’яті. Спробуйте натиснути завантаження ще раз.";
        }
    }

    public async Task PrepareOutboundAttachmentAsync(
        string sourcePath,
        string destinationPath,
        CancellationToken cancellationToken = default)
    {
        if (_outboundAttachmentService is null) { OutboundAttachmentStatus = "Outbound attachment service unavailable"; return; }
        try
        {
            var target = new RecipientAttachmentTarget(new RecipientId(RecipientId), new RecipientKeyId(CertificateThumbprint));
            var result = await _outboundAttachmentService.PrepareAndStageAsync(
                new MultiRecipientAttachmentPreparationRequest(sourcePath,
                    new DocumentAccessPolicy(expiresAt: DateTimeOffset.UtcNow.AddMinutes(15)), [target]),
                destinationPath, cancellationToken);
            OutboundAttachmentStatus = result.Succeeded
                ? $"Encrypted attachment staged: {Path.GetFileName(result.StagedPath)}"
                : result.FailureReason ?? "Encrypted attachment staging failed.";
        }
        catch (ArgumentException exception) { OutboundAttachmentStatus = exception.Message; }
    }

    public async Task ConfigureLocalRecipientProfileAsync(CancellationToken cancellationToken = default)
    {
        if (_localRecipientProfileProvider is null) { LocalProfileStatus = "Local profile service unavailable"; return; }
        try
        {
            var result = await _localRecipientProfileProvider.ConfigureAsync(
                new RecipientId(LocalRecipientId), new RecipientKeyId(LocalCertificateThumbprint), cancellationToken);
            LocalProfileStatus = result.Succeeded ? "Local recipient profile configured" : result.FailureReason ?? result.Status.ToString();
        }
        catch (ArgumentException exception) { LocalProfileStatus = exception.Message; }
    }

    public async Task OpenReceivedAttachmentAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (_receivedAttachmentFileService is null) { DocumentStatus = "Unavailable"; LastOperation = "Received attachment service unavailable."; return; }
        SelectedDocumentName = Path.GetFileName(path);
        PreviewText = null;
        DocumentStatus = "Opening received attachment";
        var result = await _receivedAttachmentFileService.OpenAsync(path, cancellationToken);
        if (!result.Succeeded || result.PreviewSession is null)
        { DocumentStatus = result.Status.ToString(); LastOperation = result.FailureReason ?? "Received attachment open failed."; return; }
        await using var session = result.PreviewSession;
        using var reader = new StreamReader(session.ContentStream, Encoding.UTF8, true, leaveOpen: false);
        var text = new DocumentTextBuffer();
        var characters = new char[4096];
        try
        {
            int count;
            while ((count = await reader.ReadAsync(characters.AsMemory(), cancellationToken)) != 0)
                text.Append(characters.AsSpan(0, count));
            PreviewText = text;
        }
        catch { text.Dispose(); throw; }
        finally { Array.Clear(characters); }
        DocumentStatus = "Preview ready";
        LastOperation = "Received .aegis attachment opened in memory.";
    }

    public async Task InspectRecipientCertificateAsync(CancellationToken cancellationToken = default)
    {
        if (!TryCreateEnrollmentRequest(out var request)) return;
        var result = await _certificateEnrollmentService!.InspectAsync(request!, cancellationToken);
        CertificateEnrollmentStatus = result.Status.ToString();
        CertificateFingerprint = result.Succeeded
            ? $"{result.CertificateSubject}\n{result.CanonicalFingerprint}"
            : result.FailureReason ?? "Certificate inspection failed.";
        IsCertificateFingerprintConfirmed = false;
        _inspectedRecipientId = result.Succeeded ? RecipientId : null;
        _inspectedThumbprint = result.Succeeded ? CertificateThumbprint : null;
    }

    public async Task EnrollRecipientCertificateAsync(CancellationToken cancellationToken = default)
    {
        if (!IsCertificateFingerprintConfirmed || _inspectedRecipientId != RecipientId || _inspectedThumbprint != CertificateThumbprint)
        {
            CertificateEnrollmentStatus = "Confirmation required";
            return;
        }
        if (!TryCreateEnrollmentRequest(out var request)) return;
        var result = await _certificateEnrollmentService!.EnrollAsync(request!, cancellationToken);
        CertificateEnrollmentStatus = result.Succeeded
            ? "Certificate enrolled"
            : result.FailureReason ?? result.Status.ToString();
        IsCertificateFingerprintConfirmed = false;
    }

    public async Task OpenTextDocumentAsync(string sourcePath, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePath);

        SelectedDocumentName = Path.GetFileName(sourcePath);
        PreviewText = null;
        DocumentStatus = "Preparing";
        LastOperation = "Encrypting selected text document.";

        var accessPolicy = new DocumentAccessPolicy(
            timeToLive: TimeSpan.FromMinutes(15),
            expiresAt: DateTimeOffset.UtcNow.AddMinutes(15));

        var prepareResult = await _secureDocumentService.PrepareAsync(
            new PrepareDocumentRequest(sourcePath, accessPolicy),
            cancellationToken);

        if (!prepareResult.Succeeded || prepareResult.Descriptor is null || prepareResult.EncryptedPayload is null)
        {
            DocumentStatus = prepareResult.Status.ToString();
            LastOperation = prepareResult.FailureReason ?? "Document preparation failed.";
            return;
        }

        DocumentStatus = "Waiting for protected open";
        LastOperation = "Opening encrypted preview.";

        var openResult = await _secureDocumentService.OpenForViewingAsync(
            new OpenSecureDocumentRequest(
                prepareResult.Descriptor.Metadata.Id,
                prepareResult.Descriptor.AccessPolicy)
            {
                Descriptor = prepareResult.Descriptor,
                EncryptedPayload = prepareResult.EncryptedPayload
            },
            cancellationToken);

        if (!openResult.Succeeded || openResult.PreviewSession is null)
        {
            DocumentStatus = openResult.Status.ToString();
            LastOperation = openResult.FailureReason ?? "Document open failed.";
            return;
        }

        await using var previewSession = openResult.PreviewSession;
        using var reader = new StreamReader(
            previewSession.ContentStream,
            Encoding.UTF8,
            detectEncodingFromByteOrderMarks: true,
            leaveOpen: false);

        var text = new DocumentTextBuffer();
        var characters = new char[4096];
        try
        {
            int count;
            while ((count = await reader.ReadAsync(characters.AsMemory(), cancellationToken)) != 0)
                text.Append(characters.AsSpan(0, count));
            PreviewText = text;
        }
        catch { text.Dispose(); throw; }
        finally { Array.Clear(characters); }
        DocumentStatus = "Preview ready";
        LastOperation = "Secure TXT workflow completed.";
    }

    public void RefreshSessionStatus()
    {
        OnPropertyChanged(nameof(SessionStatus));
    }

    private bool TryCreateEnrollmentRequest(out RecipientCertificateEnrollmentRequest? request)
    {
        request = null;
        if (_certificateEnrollmentService is null)
        {
            CertificateEnrollmentStatus = "Enrollment service unavailable";
            return false;
        }
        try
        {
            request = new(new RecipientId(RecipientId), new RecipientKeyId(CertificateThumbprint));
            return true;
        }
        catch (ArgumentException exception)
        {
            CertificateEnrollmentStatus = exception.Message;
            return false;
        }
    }

    private void InvalidateCertificateInspection()
    {
        _inspectedRecipientId = null;
        _inspectedThumbprint = null;
        IsCertificateFingerprintConfirmed = false;
    }

    private static string FormatLabel(DocumentContentType contentType) =>
        contentType == DocumentContentType.Pdf ? "PDF" :
        contentType == DocumentContentType.Docx ? "Word" :
        contentType == DocumentContentType.Xlsx ? "Excel" : "TXT";

    private void SetField<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return;
        }

        field = value;
        OnPropertyChanged(propertyName);
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}
