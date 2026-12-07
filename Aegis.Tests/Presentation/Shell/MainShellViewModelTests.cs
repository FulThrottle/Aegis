using System.Text;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.SecureFiles;
using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Cryptography;
using Aegis.Domain.Documents;
using Aegis.Presentation.ViewModels.Shell;

namespace Aegis.Tests.Presentation.Shell;

[TestClass]
public sealed class MainShellViewModelTests
{
    [TestMethod]
    public async Task ElementPdf_VisualPagesRequireHelloAndClearOnClose()
    {
        var calls = new List<string>();
        var pages = new DocumentPagePreview(new[] { new byte[] { 1,2,3 } });
        var vm = new MainShellViewModel(new FakeSessionState(),new FakeSecureDocumentService(),
            documentTextPreviewService:new Aegis.Infrastructure.Documents.DocumentTextPreviewService(),
            attachmentGate:new ElementGate(()=>{calls.Add("hello");return ProtectedActionResult.Allowed();}),
            pagePreviewService:new ElementPages(()=>{calls.Add("render");return Task.FromResult(pages);}));
        await vm.OpenElementAttachmentAsync("sample.pdf",ct=>
        {
            calls.Add("read");
            return Task.FromResult(new DocumentPreviewSession(new DocumentId("pdf"),DocumentContentType.Pdf,
                new MemoryStream(new byte[]{1}),new DocumentAccessPolicy()));
        });
        CollectionAssert.AreEqual(new[] {"hello","read","render"},calls);
        Assert.AreSame(pages,vm.PagePreview);
        vm.ClosePreview();
        Assert.IsNull(vm.PagePreview);
        Assert.IsTrue(pages.Pages[0].All(b=>b==0));
    }

    [TestMethod]
    public async Task ElementPdf_ClosedDuringRenderingDiscardsAndClearsLatePages()
    {
        var pending = new TaskCompletionSource<DocumentPagePreview>();
        var vm = new MainShellViewModel(new FakeSessionState(),new FakeSecureDocumentService(),
            documentTextPreviewService:new Aegis.Infrastructure.Documents.DocumentTextPreviewService(),
            attachmentGate:new ElementGate(ProtectedActionResult.Allowed),pagePreviewService:new ElementPages(()=>pending.Task));
        var open = vm.OpenElementAttachmentAsync("sample.pdf",ct=>Task.FromResult(new DocumentPreviewSession(
            new DocumentId("pdf"),DocumentContentType.Pdf,new MemoryStream(new byte[]{1}),new DocumentAccessPolicy())));
        vm.ClearProtectedSession();
        var bytes = new byte[] {1,2,3};
        pending.SetResult(new DocumentPagePreview(new[]{bytes}));
        await open;
        Assert.IsNull(vm.PagePreview);
        Assert.IsTrue(bytes.All(b=>b==0));
    }

    private sealed class ElementPages(Func<Task<DocumentPagePreview>> render) : IDocumentPagePreviewService
    {
        public Task<DocumentPagePreview> RenderPdfAsync(DocumentPreviewSession session,CancellationToken cancellationToken=default)=>render();
    }


    [TestMethod]
    public async Task ElementAttachment_HelloPrecedesReadAndEveryOpenPromptsAgain()
    {
        var order = new List<string>();
        var gate = new ElementGate(() => { order.Add("hello"); return ProtectedActionResult.Allowed(); });
        var vm = new MainShellViewModel(new FakeSessionState(), new FakeSecureDocumentService(),
            documentTextPreviewService: new Aegis.Infrastructure.Documents.DocumentTextPreviewService(), attachmentGate: gate);
        var buffers = new List<byte[]>();
        Task<DocumentPreviewSession> Load(CancellationToken ct)
        {
            order.Add("read");
            var bytes = Encoding.UTF8.GetBytes("Test1: український текст");
            buffers.Add(bytes);
            return Task.FromResult(new DocumentPreviewSession(new DocumentId("ordinary"), DocumentContentType.PlainText,
                new Aegis.Infrastructure.SecureFiles.ZeroingReadOnlyMemoryStream(bytes), new DocumentAccessPolicy()));
        }
        await vm.OpenElementAttachmentAsync("Test1.txt", Load);
        Assert.AreEqual("Test1: український текст", vm.PreviewText!.Memory.Span.ToString());
        await vm.OpenElementAttachmentAsync("Test1.txt", Load);
        CollectionAssert.AreEqual(new[] { "hello", "read", "hello", "read" }, order);
        Assert.IsTrue(buffers.All(b => b.All(v => v == 0)));
        vm.ClosePreview();
        Assert.IsNull(vm.PreviewText);
    }

    [TestMethod]
    public async Task ElementAttachment_DeniedHelloNeverReadsBytes()
    {
        var vm = new MainShellViewModel(new FakeSessionState(), new FakeSecureDocumentService(),
            documentTextPreviewService: new Aegis.Infrastructure.Documents.DocumentTextPreviewService(),
            attachmentGate: new ElementGate(() => ProtectedActionResult.DeniedTerminateRequired(AuthenticationStatus.Cancelled)));
        var reads = 0;
        await vm.OpenElementAttachmentAsync("Test1.txt", ct => { reads++; throw new InvalidOperationException(); });
        Assert.AreEqual(0, reads);
        Assert.IsNull(vm.PreviewText);
    }

    [TestMethod]
    public async Task ElementAttachment_CloseDuringHelloPreventsRead()
    {
        MainShellViewModel? vm = null;
        vm = new MainShellViewModel(new FakeSessionState(), new FakeSecureDocumentService(),
            documentTextPreviewService: new Aegis.Infrastructure.Documents.DocumentTextPreviewService(),
            attachmentGate: new ElementGate(() => { vm!.ClosePreview(); return ProtectedActionResult.Allowed(); }));
        var reads = 0;
        await vm.OpenElementAttachmentAsync("Test1.txt", ct => { reads++; throw new InvalidOperationException(); });
        Assert.AreEqual(0, reads);
    }

    [TestMethod]
    public async Task ElementAttachment_LogoutDuringReadDisposesAndNeverRestoresPreview()
    {
        var vm = new MainShellViewModel(new FakeSessionState(), new FakeSecureDocumentService(),
            documentTextPreviewService: new Aegis.Infrastructure.Documents.DocumentTextPreviewService(),
            attachmentGate: new ElementGate(ProtectedActionResult.Allowed));
        var bytes = Encoding.UTF8.GetBytes("must disappear");
        var pending = new TaskCompletionSource<DocumentPreviewSession>();
        var opening = vm.OpenElementAttachmentAsync("Test1.txt", ct => pending.Task);
        vm.ClearProtectedSession();
        pending.SetResult(new DocumentPreviewSession(new DocumentId("ordinary"), DocumentContentType.PlainText,
            new Aegis.Infrastructure.SecureFiles.ZeroingReadOnlyMemoryStream(bytes), new DocumentAccessPolicy()));
        await opening;
        Assert.IsNull(vm.PreviewText);
        Assert.IsTrue(bytes.All(v => v == 0));
    }

    [TestMethod]
    public async Task ElementAttachment_ReadFailureDoesNotExposeContentOrExceptionSecrets()
    {
        var vm = new MainShellViewModel(new FakeSessionState(), new FakeSecureDocumentService(),
            documentTextPreviewService: new Aegis.Infrastructure.Documents.DocumentTextPreviewService(),
            attachmentGate: new ElementGate(ProtectedActionResult.Allowed));
        await vm.OpenElementAttachmentAsync("Test1.txt", ct => throw new IOException("secret token"));
        Assert.IsNull(vm.PreviewText);
        Assert.DoesNotContain("secret", vm.LastOperation);
    }

    [TestMethod]
    public async Task ElementAttachment_CloseDuringExtractionClearsLateBuffer()
    {
        var completion = new TaskCompletionSource<DocumentTextPreviewResult>();
        var service = new PendingTextPreview(completion.Task);
        var vm = new MainShellViewModel(new FakeSessionState(), new FakeSecureDocumentService(),
            documentTextPreviewService: service, attachmentGate: new ElementGate(ProtectedActionResult.Allowed));
        var opening = vm.OpenElementAttachmentAsync("late.txt", _ => Task.FromResult(
            new DocumentPreviewSession(new DocumentId("late"), DocumentContentType.PlainText,
                new MemoryStream(), new DocumentAccessPolicy())));
        vm.ClosePreview();
        Assert.IsTrue(service.Token.IsCancellationRequested);
        var buffer = new DocumentTextBuffer(); buffer.Append("late secret");
        var memory = buffer.Memory;
        completion.SetResult(new(true, buffer));
        await opening;
        Assert.IsNull(vm.PreviewText);
        Assert.AreEqual(-1, memory.Span.IndexOfAnyExcept('\0'));
    }

    private sealed class PendingTextPreview(Task<DocumentTextPreviewResult> result) : IDocumentTextPreviewService
    {
        public CancellationToken Token { get; private set; }
        public Task<DocumentTextPreviewResult> CreateAsync(DocumentPreviewSession session, CancellationToken cancellationToken = default)
        { Token = cancellationToken; return result; }
    }

    private sealed class ElementGate(Func<ProtectedActionResult> action) : IProtectedActionGate
    {
        public Task<ProtectedActionResult> AuthenticateForProtectedActionAsync(ProtectedActionRequest request,
            CancellationToken cancellationToken = default) => Task.FromResult(action());
    }


    [TestMethod]
    public async Task AmbiguousOpenReusesOperationAndClosingClearsPreview()
    {
        var workflow = new RetryFileWorkflow();
        var viewModel = new MainShellViewModel(new FakeSessionState(), new FakeSecureDocumentService(), protectedFileWorkflow: workflow);
        await viewModel.OpenReceivedProtectedDocumentAsync("received.aegis");
        await viewModel.OpenReceivedProtectedDocumentAsync("received.aegis");
        Assert.HasCount(2, workflow.Operations);
        Assert.AreEqual(workflow.Operations[0], workflow.Operations[1]);
        await viewModel.OpenTextDocumentAsync("notes.txt");
        Assert.IsNotNull(viewModel.PreviewText);
        viewModel.ClosePreview();
        Assert.IsNull(viewModel.PreviewText);
        viewModel.ClearProtectedSession();
        await viewModel.OpenReceivedProtectedDocumentAsync("received.aegis");
        Assert.AreNotEqual(workflow.Operations[0], workflow.Operations[2]);
    }
    private sealed class RetryFileWorkflow : IProtectedFileWorkflow
    {
        public List<OperationId> Operations { get; } = [];
        public Task<PrepareProtectedDocumentResult> SendAsync(string sourcePath, string recipientId, DocumentAccessPolicy policy, OperationId operationId, CancellationToken cancellationToken = default) =>
            Task.FromResult(PrepareProtectedDocumentResult.Failure(PrepareProtectedDocumentStatus.InternalError));
        public Task<OpenProtectedDocumentResult> OpenAsync(string packagePath, OperationId operationId, CancellationToken cancellationToken = default)
        {
            Operations.Add(operationId);
            return Task.FromResult(OpenProtectedDocumentResult.Failure(OpenProtectedDocumentStatus.TemporarilyUnavailable));
        }
    }

    [TestMethod]
    public void SessionStatus_WhenAuthenticated_ShowsAuthenticatedState()
    {
        var sessionState = new FakeSessionState();
        sessionState.MarkAuthenticated(new DateTimeOffset(2026, 7, 10, 12, 30, 0, TimeSpan.Zero));
        var viewModel = new MainShellViewModel(sessionState, new FakeSecureDocumentService());

        StringAssert.Contains(viewModel.SessionStatus, "Authenticated");
    }

    [TestMethod]
    public async Task OpenTextDocumentAsync_UsesSecureDocumentServiceAndShowsPreview()
    {
        var service = new FakeSecureDocumentService();
        var viewModel = new MainShellViewModel(new FakeSessionState(), service);

        await viewModel.OpenTextDocumentAsync("notes.txt");

        Assert.AreEqual(1, service.PrepareCallCount);
        Assert.AreEqual(1, service.OpenCallCount);
        Assert.AreEqual("Preview ready", viewModel.DocumentStatus);
        Assert.AreEqual("hello from preview", viewModel.PreviewText!.Memory.Span.ToString());
    }

    [TestMethod]
    public async Task CertificateEnrollment_RequiresInspectionAndExplicitConfirmation()
    {
        var enrollment = new FakeEnrollmentService();
        var viewModel = new MainShellViewModel(new FakeSessionState(), new FakeSecureDocumentService(), enrollment)
        {
            RecipientId = "@alice:cryptor.zt",
            CertificateThumbprint = "ABCDEF"
        };

        await viewModel.EnrollRecipientCertificateAsync();
        Assert.AreEqual(0, enrollment.EnrollCallCount);

        await viewModel.InspectRecipientCertificateAsync();
        viewModel.IsCertificateFingerprintConfirmed = true;
        await viewModel.EnrollRecipientCertificateAsync();

        Assert.AreEqual(1, enrollment.InspectCallCount);
        Assert.AreEqual(1, enrollment.EnrollCallCount);
        Assert.AreEqual("Certificate enrolled", viewModel.CertificateEnrollmentStatus);
    }

    [TestMethod]
    public async Task CertificateEnrollment_InputChangeInvalidatesConfirmation()
    {
        var enrollment = new FakeEnrollmentService();
        var viewModel = new MainShellViewModel(new FakeSessionState(), new FakeSecureDocumentService(), enrollment)
        {
            RecipientId = "@alice:cryptor.zt",
            CertificateThumbprint = "ABCDEF"
        };
        await viewModel.InspectRecipientCertificateAsync();
        viewModel.IsCertificateFingerprintConfirmed = true;
        viewModel.CertificateThumbprint = "123456";

        await viewModel.EnrollRecipientCertificateAsync();

        Assert.AreEqual(0, enrollment.EnrollCallCount);
        Assert.AreEqual("Confirmation required", viewModel.CertificateEnrollmentStatus);
    }

    private sealed class FakeSessionState : ISessionState
    {
        public bool IsAuthenticated { get; private set; }

        public DateTimeOffset? AuthenticatedAt { get; private set; }

        public void MarkAuthenticated(DateTimeOffset authenticatedAt)
        {
            IsAuthenticated = true;
            AuthenticatedAt = authenticatedAt;
        }

        public void Clear()
        {
            IsAuthenticated = false;
            AuthenticatedAt = null;
        }
    }

    private sealed class FakeSecureDocumentService : ISecureDocumentService
    {
        public int PrepareCallCount { get; private set; }

        public int OpenCallCount { get; private set; }

        public Task<OpenSecureDocumentResult> OpenForViewingAsync(
            OpenSecureDocumentRequest request,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            OpenCallCount++;

            return Task.FromResult(
                OpenSecureDocumentResult.Success(
                    new DocumentPreviewSession(
                        request.DocumentId,
                        DocumentContentType.PlainText,
                        new MemoryStream(Encoding.UTF8.GetBytes("hello from preview"), writable: false),
                        request.AccessPolicy)));
        }

        public Task<OpenSecureDocumentResult> OpenAsync(
            OpenSecureDocumentRequest request,
            CancellationToken cancellationToken = default) =>
            OpenForViewingAsync(request, cancellationToken);

        public Task<PrepareDocumentResult> PrepareAsync(
            PrepareDocumentRequest request,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            PrepareCallCount++;

            var descriptor = new SecureDocumentDescriptor(
                new SecureDocumentMetadata(
                    new DocumentId("document-1"),
                    new DocumentName("notes.txt"),
                    DocumentContentType.PlainText,
                    18,
                    DateTimeOffset.UtcNow),
                DocumentLifecycleState.Encrypted,
                request.AccessPolicy,
                new EncryptionPolicy(
                    EncryptedPayloadVersion.Current,
                    AlgorithmName.Aes256Gcm,
                    KeyScope.LocalUser));

            var payload = new EncryptedDocumentPayload(
                [1, 2, 3],
                [4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
                [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31],
                new KeyId("key-1"),
                EncryptedPayloadVersion.Current,
                AlgorithmName.Aes256Gcm);

            return Task.FromResult(PrepareDocumentResult.Success(descriptor, payload));
        }
    }

    private sealed class FakeEnrollmentService : IRecipientCertificateEnrollmentService
    {
        public int InspectCallCount { get; private set; }
        public int EnrollCallCount { get; private set; }

        public Task<RecipientCertificateEnrollmentResult> InspectAsync(
            RecipientCertificateEnrollmentRequest request, CancellationToken cancellationToken = default)
        {
            InspectCallCount++;
            return Task.FromResult(new RecipientCertificateEnrollmentResult(
                RecipientCertificateEnrollmentStatus.Succeeded,
                "AB:CD:EF", "CN=Alice"));
        }

        public Task<RecipientCertificateEnrollmentResult> EnrollAsync(
            RecipientCertificateEnrollmentRequest request, CancellationToken cancellationToken = default)
        {
            EnrollCallCount++;
            return Task.FromResult(new RecipientCertificateEnrollmentResult(
                RecipientCertificateEnrollmentStatus.Succeeded,
                "AB:CD:EF", "CN=Alice"));
        }
    }
}
