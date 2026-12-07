using Aegis.Kms.Application.Policies;

namespace Aegis.Kms.Application.Keys;

public enum DocumentReleaseStatus
{
    MaterialReady,
    RetryMaterialReady,
    InvalidRequest,
    SessionInvalid,
    DocumentUnavailable,
    Expired,
    Revoked,
    AlreadyRedeemed,
    IdempotencyConflict,
    WrappedKeyUnavailable,
    ProviderUnavailable
}

public sealed class DocumentReleaseResult : IDisposable
{
    public DocumentReleaseResult(
        DocumentReleaseStatus status,
        string? releaseSessionId = null,
        DateTimeOffset? expiresAt = null,
        IKeyMaterialLease? material = null)
    {
        Status = status;
        ReleaseSessionId = releaseSessionId;
        ExpiresAt = expiresAt;
        Material = material;
    }

    public DocumentReleaseStatus Status { get; }
    public string? ReleaseSessionId { get; }
    public DateTimeOffset? ExpiresAt { get; }
    public IKeyMaterialLease? Material { get; }
    public bool Succeeded => Status is DocumentReleaseStatus.MaterialReady or DocumentReleaseStatus.RetryMaterialReady;

    public void Dispose() => Material?.Dispose();
}

public sealed class DocumentReleaseService(
    IDocumentPolicyStore policyStore,
    IWrappedDocumentKeyStore wrappedKeyStore,
    IKmsKeyProvider keyProvider)
{
    public async Task<DocumentReleaseResult> AuthorizeAndPrepareAsync(
        AuthorizeDocumentRequest request,
        CancellationToken cancellationToken = default)
    {
        var authorization = await policyStore.AuthorizeAsync(request, cancellationToken);
        if (!authorization.Authorized || authorization.ReleaseSessionId is null || authorization.ReleaseExpiresAt is null)
        {
            return new(Map(authorization.Status));
        }

        var wrappedKey = await wrappedKeyStore.ReadWrappedKeyAsync(request.DocumentId, cancellationToken);
        if (wrappedKey is null)
        {
            return new(DocumentReleaseStatus.WrappedKeyUnavailable);
        }

        var unwrapped = await keyProvider.UnwrapAsync(wrappedKey, cancellationToken);
        if (!unwrapped.Succeeded || unwrapped.Lease is null)
        {
            unwrapped.Lease?.Dispose();
            return new(DocumentReleaseStatus.ProviderUnavailable);
        }

        if (unwrapped.Lease.Material.Length != 32)
        {
            unwrapped.Lease.Dispose();
            return new(DocumentReleaseStatus.ProviderUnavailable);
        }

        return new(
            authorization.Status == PolicyAuthorizationStatus.RetrySameOperation
                ? DocumentReleaseStatus.RetryMaterialReady
                : DocumentReleaseStatus.MaterialReady,
            authorization.ReleaseSessionId,
            authorization.ReleaseExpiresAt,
            unwrapped.Lease);
    }

    private static DocumentReleaseStatus Map(PolicyAuthorizationStatus status) => status switch
    {
        PolicyAuthorizationStatus.InvalidRequest => DocumentReleaseStatus.InvalidRequest,
        PolicyAuthorizationStatus.SessionInvalid => DocumentReleaseStatus.SessionInvalid,
        PolicyAuthorizationStatus.Expired => DocumentReleaseStatus.Expired,
        PolicyAuthorizationStatus.Revoked => DocumentReleaseStatus.Revoked,
        PolicyAuthorizationStatus.AlreadyRedeemed => DocumentReleaseStatus.AlreadyRedeemed,
        PolicyAuthorizationStatus.IdempotencyConflict => DocumentReleaseStatus.IdempotencyConflict,
        _ => DocumentReleaseStatus.DocumentUnavailable
    };
}
