using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Application.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;

namespace Aegis.Tests.Application.SecureFiles;

[TestClass]
public sealed class ProtectedDocumentWorkflowTests
{
    [TestMethod]
    public async Task OpenAsync_InvalidPackage_StopsBeforeProtectedAuthenticationAndKms()
    {
        var codec = new FakeCodec(
            SecurePackageValidationResult.Failure(SecurePackageValidationStatus.Invalid, "Invalid package."));
        var gate = new FakeGate(ProtectedActionResult.Allowed());
        var kms = new FakeKmsPolicyClient();
        var opener = new FakeOpener();
        var workflow = new OpenProtectedDocumentWorkflow(codec, gate, kms, opener);

        var result = await workflow.OpenAsync(CreateOpenRequest());

        Assert.AreEqual(OpenProtectedDocumentStatus.InvalidPackage, result.Status);
        Assert.AreEqual(0, gate.CallCount);
        Assert.AreEqual(0, kms.TotalCallCount);
        Assert.AreEqual(0, opener.CallCount);
    }

    [TestMethod]
    public async Task OpenAsync_WhenHelloGateDenies_StopsBeforeKmsAndOpen()
    {
        var kms = new FakeKmsPolicyClient();
        var opener = new FakeOpener();
        var workflow = new OpenProtectedDocumentWorkflow(
            new FakeCodec(SecurePackageValidationResult.Valid(CreateDescriptor())),
            new FakeGate(ProtectedActionResult.DeniedTerminateRequired(AuthenticationStatus.Cancelled, "Cancelled.")),
            kms,
            opener);

        var result = await workflow.OpenAsync(CreateOpenRequest());

        Assert.AreEqual(OpenProtectedDocumentStatus.AuthenticationDenied, result.Status);
        Assert.AreEqual(0, kms.TotalCallCount);
        Assert.AreEqual(0, opener.CallCount);
    }

    [TestMethod]
    public async Task OpenAsync_WhenKmsDenies_DoesNotDecryptOrExposePreview()
    {
        var kms = new FakeKmsPolicyClient
        {
            ReleaseResult = KmsReleaseResult.Failure(KmsAccessStatus.Revoked, "Revoked.")
        };
        var opener = new FakeOpener();
        var workflow = new OpenProtectedDocumentWorkflow(
            new FakeCodec(SecurePackageValidationResult.Valid(CreateDescriptor())),
            new FakeGate(ProtectedActionResult.Allowed()),
            kms,
            opener);

        var result = await workflow.OpenAsync(CreateOpenRequest());

        Assert.AreEqual(OpenProtectedDocumentStatus.Revoked, result.Status);
        Assert.IsNull(result.PreviewSession);
        Assert.AreEqual(1, kms.AuthorizeCallCount);
        Assert.AreEqual(0, opener.CallCount);
    }

    [TestMethod]
    public async Task OpenAsync_Success_UsesRequiredSecurityOrderAndOnlyThenReturnsPreview()
    {
        var order = new List<string>();
        var descriptor = CreateDescriptor();
        var release = new ReleaseMaterial("release-1", DateTimeOffset.UtcNow.AddMinutes(1), [6, 5, 4]);
        var preview = CreatePreviewSession();
        var codec = new FakeCodec(SecurePackageValidationResult.Valid(descriptor), order);
        var gate = new FakeGate(ProtectedActionResult.Allowed(), order);
        var kms = new FakeKmsPolicyClient(order)
        {
            ReleaseResult = KmsReleaseResult.MaterialReady(release)
        };
        var opener = new FakeOpener(order) { Result = SecurePackageOpenResult.Success(preview) };
        var workflow = new OpenProtectedDocumentWorkflow(codec, gate, kms, opener);

        var result = await workflow.OpenAsync(CreateOpenRequest());

        CollectionAssert.AreEqual(
            new[] { "validate", "hello", "authorize", "open" },
            order);
        Assert.IsTrue(result.Succeeded);
        Assert.AreSame(preview, result.PreviewSession);
        CollectionAssert.AreEqual(new byte[3], release.Content);
        await result.PreviewSession!.DisposeAsync();
    }

    [TestMethod]
    public async Task PrepareAndSendAsync_WhenHelloDenies_DoesNotPrepareOrHandoff()
    {
        var preparation = new FakePreparationService();
        var handoff = new FakeHandoff();
        var kms = new FakeKmsPolicyClient();
        var workflow = new PrepareProtectedDocumentWorkflow(
            new FakeGate(ProtectedActionResult.DeniedTerminateRequired(AuthenticationStatus.Failed)),
            preparation,
            handoff,
            kms);

        var result = await workflow.PrepareAndSendAsync(CreatePrepareRequest());

        Assert.AreEqual(PrepareProtectedDocumentStatus.AuthenticationDenied, result.Status);
        Assert.AreEqual(0, preparation.CallCount);
        Assert.AreEqual(0, handoff.CallCount);
    }

    [TestMethod]
    public async Task PrepareAndSendAsync_Success_HandoffReceivesOnlyPreparedPackage()
    {
        var package = new ProtectedPackage([1, 2, 3, 4]);
        var preparation = new FakePreparationService
        {
            Result = ProtectedPackagePreparationResult.Success(package, CreateDescriptor())
        };
        var handoff = new FakeHandoff { Result = new ProtectedPackageHandoffResult(true, "delivery-receipt") };
        var kms = new FakeKmsPolicyClient { MutationResult = KmsMutationResult.Success() };
        var workflow = new PrepareProtectedDocumentWorkflow(
            new FakeGate(ProtectedActionResult.Allowed()),
            preparation,
            handoff,
            kms);
        var request = CreatePrepareRequest();

        var result = await workflow.PrepareAndSendAsync(request);

        Assert.IsTrue(result.Succeeded);
        Assert.AreSame(request.Plaintext, preparation.LastRequest?.Plaintext);
        Assert.AreSame(package, handoff.LastPackage);
        Assert.AreSame(package, result.Package);
        Assert.AreEqual(1, kms.MutationCallCount);
    }

    [TestMethod]
    public async Task PrepareAndSendAsync_HandoffFailure_ReportsCompensationWithoutPlaintextHandoff()
    {
        var package = new ProtectedPackage([0x41, 0x45, 0x47, 0x49, 0x53]);
        var preparation = new FakePreparationService { Result = ProtectedPackagePreparationResult.Success(package, CreateDescriptor()) };
        var handoff = new FakeHandoff { Result = new ProtectedPackageHandoffResult(false, FailureReason: "send failed") };
        var kms = new FakeKmsPolicyClient();
        var workflow = new PrepareProtectedDocumentWorkflow(new FakeGate(ProtectedActionResult.Allowed()), preparation, handoff, kms);

        var result = await workflow.PrepareAndSendAsync(CreatePrepareRequest());

        Assert.AreEqual(PrepareProtectedDocumentStatus.HandoffFailed, result.Status);
        Assert.AreSame(package, handoff.LastPackage);
        Assert.AreSame(package, result.Package);
        Assert.IsNotNull(result.Descriptor);
        Assert.AreEqual(1, kms.MutationCallCount);
    }

    private static OpenProtectedDocumentRequest CreateOpenRequest() =>
        new(new ProtectedPackage([0x41, 0x45, 0x47, 0x49, 0x53]), new OperationId("operation-1"));

    private static PrepareProtectedDocumentRequest CreatePrepareRequest() =>
        new(
            new MemoryStream("hello"u8.ToArray(), writable: false),
            new DocumentName("notes.txt"),
            DocumentContentType.PlainText,
            new DocumentAccessPolicy(oneOpen: true, timeToLive: TimeSpan.FromMinutes(5)),
            "recipient-1",
            new OperationId("operation-1"));

    private static SecurePackageDescriptor CreateDescriptor() =>
        new(
            new DocumentId("document-1"),
            new GrantReference("grant-1"),
            new PolicyDigest("policy-digest"),
            new RegistrationContextDigest("registration-digest"));

    private static DocumentPreviewSession CreatePreviewSession() =>
        new(
            new DocumentId("document-1"),
            DocumentContentType.PlainText,
            new MemoryStream("preview"u8.ToArray(), writable: false),
            new DocumentAccessPolicy(oneOpen: true, timeToLive: TimeSpan.FromMinutes(5)));

    private sealed class FakeCodec : ISecurePackageV3Codec
    {
        private readonly List<string>? _order;
        public FakeCodec(SecurePackageValidationResult result, List<string>? order = null)
        {
            Result = result;
            _order = order;
        }
        public SecurePackageValidationResult Result { get; set; }
        public Task<SecurePackageValidationResult> ValidateStructureAsync(ProtectedPackage package, CancellationToken cancellationToken = default)
        {
            _order?.Add("validate");
            return Task.FromResult(Result);
        }
    }

    private sealed class FakeGate : IProtectedActionGate
    {
        private readonly ProtectedActionResult _result;
        private readonly List<string>? _order;
        public FakeGate(ProtectedActionResult result, List<string>? order = null)
        {
            _result = result;
            _order = order;
        }
        public int CallCount { get; private set; }
        public Task<ProtectedActionResult> AuthenticateForProtectedActionAsync(ProtectedActionRequest request, CancellationToken cancellationToken = default)
        {
            CallCount++;
            _order?.Add("hello");
            return Task.FromResult(_result);
        }
    }

    private sealed class FakeKmsPolicyClient : IKmsPolicyClient
    {
        private readonly List<string>? _order;
        public FakeKmsPolicyClient(List<string>? order = null) => _order = order;
        public int AuthorizeCallCount { get; private set; }
        public int RetryCallCount { get; private set; }
        public int MutationCallCount { get; private set; }
        public int TotalCallCount => AuthorizeCallCount + RetryCallCount + MutationCallCount;
        public KmsReleaseResult ReleaseResult { get; set; } = KmsReleaseResult.Failure(KmsAccessStatus.AccessDenied);
        public KmsMutationResult MutationResult { get; set; } = KmsMutationResult.Success();
        public Task<KmsBeginRegistrationResult> BeginProtectedDocumentRegistrationAsync(BeginProtectedDocumentRegistrationRequest request, CancellationToken cancellationToken = default)
        {
            MutationCallCount++;
            return Task.FromResult(KmsBeginRegistrationResult.Failure(KmsMutationStatus.AccessDenied));
        }
        public Task<KmsMutationResult> RegisterProtectedDocumentAsync(RegisterProtectedDocumentRequest request, CancellationToken cancellationToken = default)
        {
            MutationCallCount++;
            return Task.FromResult(KmsMutationResult.Success());
        }
        public Task<KmsMutationResult> ConfirmProtectedDeliveryAsync(ConfirmProtectedDeliveryRequest request, CancellationToken cancellationToken = default)
        {
            MutationCallCount++;
            return Task.FromResult(MutationResult);
        }
        public Task<KmsMutationResult> ReportProtectedDeliveryFailureAsync(ReportProtectedDeliveryFailureRequest request, CancellationToken cancellationToken = default)
        {
            MutationCallCount++;
            return Task.FromResult(MutationResult);
        }
        public Task<KmsReleaseResult> AuthorizeOpenAsync(AuthorizeOpenRequest request, CancellationToken cancellationToken = default)
        {
            AuthorizeCallCount++;
            _order?.Add("authorize");
            return Task.FromResult(ReleaseResult);
        }
        public Task<KmsReleaseResult> RetryReleaseAsync(DocumentId documentId, OperationId operationId, CancellationToken cancellationToken = default)
        {
            RetryCallCount++;
            return Task.FromResult(ReleaseResult);
        }
        public Task<KmsMutationResult> RevokeProtectedDocumentAsync(RevokeProtectedDocumentRequest request, CancellationToken cancellationToken = default)
        {
            MutationCallCount++;
            return Task.FromResult(KmsMutationResult.Success());
        }
    }

    private sealed class FakeOpener : ISecurePackageOpener
    {
        private readonly List<string>? _order;
        public FakeOpener(List<string>? order = null) => _order = order;
        public int CallCount { get; private set; }
        public SecurePackageOpenResult Result { get; set; } = SecurePackageOpenResult.Failure();
        public Task<SecurePackageOpenResult> OpenAsync(ProtectedPackage package, ReleaseMaterial releaseMaterial, CancellationToken cancellationToken = default)
        {
            CallCount++;
            _order?.Add("open");
            return Task.FromResult(Result);
        }
    }

    private sealed class FakePreparationService : IProtectedPackagePreparationService
    {
        public int CallCount { get; private set; }
        public ProtectedPackagePreparationRequest? LastRequest { get; private set; }
        public ProtectedPackagePreparationResult Result { get; set; } = ProtectedPackagePreparationResult.Failure();
        public Task<ProtectedPackagePreparationResult> PrepareAsync(ProtectedPackagePreparationRequest request, CancellationToken cancellationToken = default)
        {
            CallCount++;
            LastRequest = request;
            return Task.FromResult(Result);
        }
    }

    private sealed class FakeHandoff : IProtectedPackageHandoff
    {
        public int CallCount { get; private set; }
        public ProtectedPackage? LastPackage { get; private set; }
        public ProtectedPackageHandoffResult Result { get; set; } = new(false);
        public Task<ProtectedPackageHandoffResult> SendAsync(ProtectedPackage package, CancellationToken cancellationToken = default)
        {
            CallCount++;
            LastPackage = package;
            return Task.FromResult(Result);
        }
    }
}
