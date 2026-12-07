namespace Aegis.Kms.Application.Policies;

public enum PolicyAuthorizationStatus
{
    Authorized,
    RetrySameOperation,
    InvalidRequest,
    SessionInvalid,
    DocumentUnavailable,
    Expired,
    Revoked,
    AlreadyRedeemed,
    IdempotencyConflict,
    TemporarilyUnavailable
}

public sealed record AuthorizeDocumentRequest(
    string AccountId,
    string SessionId,
    string DocumentId,
    string GrantReference,
    Guid OperationId,
    string RequestDigest,
    string PackageDigest,
    string PolicyDigest,
    string RegistrationContextDigest);

public sealed record PolicyAuthorizationResult(
    PolicyAuthorizationStatus Status,
    string? ReleaseSessionId = null,
    DateTimeOffset? ReleaseExpiresAt = null)
{
    public bool Authorized => Status is PolicyAuthorizationStatus.Authorized or PolicyAuthorizationStatus.RetrySameOperation;
}

public enum PolicyMutationStatus
{
    Succeeded,
    AlreadyCompleted,
    InvalidRequest,
    NotFoundOrUnavailable,
    IdempotencyConflict,
    TemporarilyUnavailable
}

public sealed record RevokeDocumentCommand(
    string ActorAccountId,
    string DocumentId,
    Guid OperationId,
    string RequestDigest,
    string ReasonCategory);

public sealed record UpdateDeliveryCommand(
    string ActorAccountId,
    string DocumentId,
    string GrantReference,
    Guid OperationId,
    string RequestDigest,
    bool Delivered,
    string ReferenceOrFailureCategory);

public sealed record PolicyMutationResult(PolicyMutationStatus Status);

public sealed record DocumentPolicySnapshot(string DocumentId, string State, string DeliveryState, DateTimeOffset ExpiresAt, bool OneOpen);

public interface IDocumentPolicyStore
{
    Task<DocumentPolicySnapshot?> ReadStatusAsync(string actorId, string documentId, CancellationToken cancellationToken = default)
        => Task.FromResult<DocumentPolicySnapshot?>(null);

    Task<PolicyAuthorizationResult> AuthorizeAsync(
        AuthorizeDocumentRequest request,
        CancellationToken cancellationToken = default);

    Task<PolicyMutationResult> RevokeAsync(
        RevokeDocumentCommand command,
        CancellationToken cancellationToken = default);

    Task<PolicyMutationResult> UpdateDeliveryAsync(
        UpdateDeliveryCommand command,
        CancellationToken cancellationToken = default);
}

public interface IServerClock
{
    DateTimeOffset UtcNow { get; }
}

public interface IMonotonicSecurityRevisionStore
{
    ValueTask<long?> ReadAsync(CancellationToken cancellationToken = default);
    ValueTask WriteAsync(long revision, CancellationToken cancellationToken = default);
}
