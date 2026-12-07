using Aegis.Application.Abstractions.Documents;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;

namespace Aegis.Application.Abstractions.SecureFiles;

public enum SecurePackageValidationStatus
{
    Valid,
    Invalid,
    UnsupportedVersion,
    TooLarge,
    InternalError
}

public sealed record SecurePackageDescriptor(
    DocumentId DocumentId,
    GrantReference GrantReference,
    PolicyDigest PolicyDigest,
    RegistrationContextDigest RegistrationContextDigest,
    string? PackageDigest = null);

public sealed record SecurePackageValidationResult(
    SecurePackageValidationStatus Status,
    SecurePackageDescriptor? Descriptor = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == SecurePackageValidationStatus.Valid && Descriptor is not null;
    public static SecurePackageValidationResult Valid(SecurePackageDescriptor descriptor) =>
        new(SecurePackageValidationStatus.Valid, descriptor);
    public static SecurePackageValidationResult Failure(SecurePackageValidationStatus status, string? reason = null) =>
        new(status, null, reason);
}

public interface ISecurePackageV3Codec
{
    Task<SecurePackageValidationResult> ValidateStructureAsync(
        ProtectedPackage package,
        CancellationToken cancellationToken = default);
}

public interface ISecurePackageOpener
{
    Task<SecurePackageOpenResult> OpenAsync(
        ProtectedPackage package,
        ReleaseMaterial releaseMaterial,
        CancellationToken cancellationToken = default);
}

public sealed record SecurePackageOpenResult(
    bool Succeeded,
    DocumentPreviewSession? PreviewSession = null,
    string? FailureReason = null)
{
    public static SecurePackageOpenResult Success(DocumentPreviewSession previewSession) => new(true, previewSession);
    public static SecurePackageOpenResult Failure(string? reason = null) => new(false, null, reason);
}

public interface IProtectedPackagePreparationService
{
    Task<ProtectedPackagePreparationResult> PrepareAsync(
        ProtectedPackagePreparationRequest request,
        CancellationToken cancellationToken = default);
}

public sealed record ProtectedPackagePreparationRequest(
    Stream Plaintext,
    DocumentName DocumentName,
    DocumentContentType ContentType,
    DocumentAccessPolicy AccessPolicy,
    string RecipientId,
    OperationId OperationId);

public sealed record ProtectedPackagePreparationResult(
    bool Succeeded,
    ProtectedPackage? Package = null,
    SecurePackageDescriptor? Descriptor = null,
    string? FailureReason = null)
{
    public static ProtectedPackagePreparationResult Success(
        ProtectedPackage package,
        SecurePackageDescriptor descriptor) => new(true, package, descriptor);

    public static ProtectedPackagePreparationResult Failure(string? reason = null) => new(false, null, null, reason);
}

public interface IProtectedPackageHandoff
{
    Task<ProtectedPackageHandoffResult> SendAsync(
        ProtectedPackage package,
        CancellationToken cancellationToken = default);
}

public sealed record ProtectedPackageHandoffResult(
    bool Succeeded,
    string? DeliveryReceiptReference = null,
    string? FailureReason = null,
    bool RequiresUserDeliveryConfirmation = false,
    string? StagedPath = null);
