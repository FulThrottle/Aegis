using Aegis.Kms.Application.Policies;

namespace Aegis.Kms.Application.Keys;

public sealed record RecipientReleaseResult(PolicyAuthorizationStatus Status, string? ReleaseSessionId = null,
    DateTimeOffset? ExpiresAt = null, WrappedDocumentKey? WrappedKey = null)
{
    public bool Succeeded => Status is PolicyAuthorizationStatus.Authorized or PolicyAuthorizationStatus.RetrySameOperation && WrappedKey is not null;
}

// The live recipient path never invokes a key provider or handles a plaintext DEK.
public sealed class RecipientDocumentReleaseService(IDocumentPolicyStore policies, IWrappedDocumentKeyStore keys)
{
    public async Task<RecipientReleaseResult> AuthorizeAsync(AuthorizeDocumentRequest request, CancellationToken cancellationToken = default)
    {
        var authorized = await policies.AuthorizeAsync(request, cancellationToken);
        if (!authorized.Authorized) return new(authorized.Status);
        var wrapped = await keys.ReadWrappedKeyAsync(request.DocumentId, cancellationToken);
        if (wrapped is null || wrapped.Algorithm != "RSA-OAEP-256-RECIPIENT" || wrapped.Content.Length is < 256 or > 512)
            return new(PolicyAuthorizationStatus.DocumentUnavailable);
        // Revalidate after asynchronous reads, including revocation/session replacement/expiry.
        var rechecked = await policies.AuthorizeAsync(request, cancellationToken);
        return rechecked.Authorized
            ? new(authorized.Status, rechecked.ReleaseSessionId, rechecked.ReleaseExpiresAt, wrapped)
            : new(rechecked.Status);
    }
}
