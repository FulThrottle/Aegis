using Aegis.Application.Abstractions.Documents;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;

namespace Aegis.Application.Abstractions.SecureFiles;

public sealed record OpenProtectedDocumentRequest(ProtectedPackage Package, OperationId OperationId);

public enum OpenProtectedDocumentStatus
{
    Succeeded,
    InvalidPackage,
    UnsupportedPackage,
    PackageTooLarge,
    AuthenticationDenied,
    NotYetAvailable,
    AlreadyRedeemed,
    Expired,
    Revoked,
    DeviceNotAuthorized,
    RetrySameOperation,
    AccessDenied,
    InvalidPayload,
    TemporarilyUnavailable,
    InternalError
}

public sealed record OpenProtectedDocumentResult(
    OpenProtectedDocumentStatus Status,
    DocumentPreviewSession? PreviewSession = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == OpenProtectedDocumentStatus.Succeeded && PreviewSession is not null;
    public static OpenProtectedDocumentResult Success(DocumentPreviewSession session) =>
        new(OpenProtectedDocumentStatus.Succeeded, session);
    public static OpenProtectedDocumentResult Failure(OpenProtectedDocumentStatus status, string? reason = null) =>
        new(status, null, reason);
}

public interface IOpenProtectedDocumentWorkflow
{
    Task<OpenProtectedDocumentResult> OpenAsync(
        OpenProtectedDocumentRequest request,
        CancellationToken cancellationToken = default);
}

public sealed record PrepareProtectedDocumentRequest(
    Stream Plaintext,
    DocumentName DocumentName,
    DocumentContentType ContentType,
    DocumentAccessPolicy AccessPolicy,
    string RecipientId,
    OperationId OperationId);

public enum PrepareProtectedDocumentStatus
{
    Succeeded,
    AuthenticationDenied,
    InvalidSource,
    UnsupportedFormat,
    PreparationFailed,
    KmsRegistrationFailed,
    PendingDelivery,
    HandoffFailed,
    InternalError
}

public sealed record PrepareProtectedDocumentResult(
    PrepareProtectedDocumentStatus Status,
    ProtectedPackage? Package = null,
    SecurePackageDescriptor? Descriptor = null,
    string? FailureReason = null,
    string? StagedPath = null)
{
    public bool Succeeded => Status == PrepareProtectedDocumentStatus.Succeeded && Package is not null;
    public static PrepareProtectedDocumentResult Success(ProtectedPackage package) =>
        new(PrepareProtectedDocumentStatus.Succeeded, package);
    public static PrepareProtectedDocumentResult Failure(PrepareProtectedDocumentStatus status, string? reason = null) =>
        new(status, null, null, reason);
    public static PrepareProtectedDocumentResult PendingDelivery(
        ProtectedPackage package, SecurePackageDescriptor descriptor, string? reason = null, string? stagedPath = null) =>
        new(PrepareProtectedDocumentStatus.PendingDelivery, package, descriptor, reason, stagedPath);
    public static PrepareProtectedDocumentResult HandoffFailure(
        ProtectedPackage package, SecurePackageDescriptor descriptor, string? reason = null) =>
        new(PrepareProtectedDocumentStatus.HandoffFailed, package, descriptor, reason);
}

public interface IPrepareProtectedDocumentWorkflow
{
    Task<PrepareProtectedDocumentResult> PrepareAndSendAsync(
        PrepareProtectedDocumentRequest request,
        CancellationToken cancellationToken = default);
}
