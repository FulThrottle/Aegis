using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;

namespace Aegis.Application.Abstractions.SecureFiles;

public enum KmsAccessStatus
{
    MaterialReady,
    RetrySameOperation,
    NotYetAvailable,
    AlreadyRedeemed,
    Expired,
    Revoked,
    DeviceReplacedOrRevoked,
    ChallengeInvalidOrExpired,
    IdempotencyConflict,
    TemporarilyUnavailable,
    PermanentReleaseFailure,
    AccessDenied
}

public sealed class ReleaseMaterial : IDisposable
{
    private readonly byte[] _content;

    public ReleaseMaterial(string releaseSessionId, DateTimeOffset expiresAt, byte[] content, string? wrappingKeyId = null, string? wrappingAlgorithm = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(releaseSessionId);
        ArgumentNullException.ThrowIfNull(content);
        if (content.Length == 0)
        {
            throw new ArgumentException("Release material cannot be empty.", nameof(content));
        }

        ReleaseSessionId = releaseSessionId;
        WrappingKeyId = wrappingKeyId;
        WrappingAlgorithm = wrappingAlgorithm;
        ExpiresAt = expiresAt;
        _content = content.ToArray();
    }

    public string ReleaseSessionId { get; }
    public string? WrappingKeyId { get; }
    public string? WrappingAlgorithm { get; }
    public DateTimeOffset ExpiresAt { get; }
    public byte[] Content => _content.ToArray();

    public void Dispose() => Array.Clear(_content);
}

public sealed record AuthorizeOpenRequest(
    DocumentId DocumentId,
    GrantReference GrantReference,
    PolicyDigest PolicyDigest,
    RegistrationContextDigest RegistrationContextDigest,
    OperationId OperationId,
    string? PackageDigest = null);

public sealed record KmsReleaseResult(
    KmsAccessStatus Status,
    ReleaseMaterial? ReleaseMaterial = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == KmsAccessStatus.MaterialReady && ReleaseMaterial is not null;
    public static KmsReleaseResult MaterialReady(ReleaseMaterial material) =>
        new(KmsAccessStatus.MaterialReady, material);
    public static KmsReleaseResult Failure(KmsAccessStatus status, string? reason = null) =>
        new(status, null, reason);
}

public sealed class KmsWrappedDataKey
{
    private readonly byte[] _content;

    public KmsWrappedDataKey(string wrappingAlgorithm, byte[] content, string? wrappingKeyId = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(wrappingAlgorithm);
        ArgumentNullException.ThrowIfNull(content);
        if (content.Length == 0)
        {
            throw new ArgumentException("KMS-wrapped data key cannot be empty.", nameof(content));
        }

        WrappingAlgorithm = wrappingAlgorithm;
        WrappingKeyId = wrappingKeyId;
        _content = content.ToArray();
    }

    public string WrappingAlgorithm { get; }
    public string? WrappingKeyId { get; }
    public byte[] Content => _content.ToArray();
}

public sealed record RegisterProtectedDocumentRequest(
    string RegistrationId,
    SecurePackageDescriptor Descriptor,
    string RecipientId,
    DocumentAccessPolicy AccessPolicy,
    KmsWrappedDataKey WrappedDataKey,
    OperationId OperationId,
    string PackageDigest,
    string AadDigest,
    long CiphertextLength);

public sealed record BeginProtectedDocumentRegistrationRequest(
    string RecipientId,
    DocumentAccessPolicy AccessPolicy,
    OperationId OperationId,
    DocumentContentType ContentType,
    long CiphertextLength);

public sealed record PendingDocumentRegistration(
    string RegistrationId,
    SecurePackageDescriptor Descriptor,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    string WrappingKeyId,
    string WrappingAlgorithm,
    string WrappingPublicKey);

public sealed record KmsBeginRegistrationResult(
    KmsMutationStatus Status,
    PendingDocumentRegistration? Registration = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == KmsMutationStatus.Succeeded && Registration is not null;
    public static KmsBeginRegistrationResult Success(PendingDocumentRegistration registration) =>
        new(KmsMutationStatus.Succeeded, registration);
    public static KmsBeginRegistrationResult Failure(KmsMutationStatus status, string? reason = null) =>
        new(status, null, reason);
}

public sealed record ConfirmProtectedDeliveryRequest(
    DocumentId DocumentId,
    GrantReference GrantReference,
    string DeliveryReceiptReference,
    OperationId OperationId);

public sealed record ReportProtectedDeliveryFailureRequest(
    DocumentId DocumentId,
    GrantReference GrantReference,
    string FailureCategory,
    OperationId OperationId);

public sealed record RevokeProtectedDocumentRequest(
    DocumentId DocumentId,
    GrantReference GrantReference,
    string ReasonCategory,
    OperationId OperationId);

public enum KmsMutationStatus
{
    Succeeded,
    AlreadyCompleted,
    NotFound,
    InvalidState,
    Expired,
    Revoked,
    IdempotencyConflict,
    AccessDenied,
    TemporarilyUnavailable,
    InternalError
}

public sealed record KmsMutationResult(KmsMutationStatus Status, string? FailureReason = null)
{
    public bool Succeeded => Status is KmsMutationStatus.Succeeded or KmsMutationStatus.AlreadyCompleted;
    public static KmsMutationResult Success() => new(KmsMutationStatus.Succeeded);
    public static KmsMutationResult Failure(KmsMutationStatus status, string? reason = null) => new(status, reason);
}

public sealed record ProtectedDocumentStatusSnapshot(string DocumentId, string State, string DeliveryState, DateTimeOffset ExpiresAt, bool OneOpen);

public interface IKmsPolicyClient
{
    Task<ProtectedDocumentStatusSnapshot?> ReadStatusAsync(DocumentId documentId, CancellationToken cancellationToken = default) => Task.FromResult<ProtectedDocumentStatusSnapshot?>(null);
    Task<KmsBeginRegistrationResult> BeginProtectedDocumentRegistrationAsync(
        BeginProtectedDocumentRegistrationRequest request,
        CancellationToken cancellationToken = default);

    Task<KmsMutationResult> RegisterProtectedDocumentAsync(
        RegisterProtectedDocumentRequest request,
        CancellationToken cancellationToken = default);

    Task<KmsMutationResult> ConfirmProtectedDeliveryAsync(
        ConfirmProtectedDeliveryRequest request,
        CancellationToken cancellationToken = default);

    Task<KmsMutationResult> ReportProtectedDeliveryFailureAsync(
        ReportProtectedDeliveryFailureRequest request,
        CancellationToken cancellationToken = default);

    Task<KmsReleaseResult> AuthorizeOpenAsync(
        AuthorizeOpenRequest request,
        CancellationToken cancellationToken = default);

    Task<KmsReleaseResult> RetryReleaseAsync(
        DocumentId documentId,
        OperationId operationId,
        CancellationToken cancellationToken = default);

    Task<KmsMutationResult> RevokeProtectedDocumentAsync(
        RevokeProtectedDocumentRequest request,
        CancellationToken cancellationToken = default);
}

public interface IAuthoritativeClock
{
    DateTimeOffset UtcNow { get; }
}

public interface IKmsAccessTokenProvider
{
    ValueTask<string?> GetAccessTokenAsync(CancellationToken cancellationToken = default);
}
