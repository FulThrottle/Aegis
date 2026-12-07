namespace Aegis.Kms.Api.Contracts;

public sealed record SessionResponse(
    string AccountId,
    string SessionId,
    string AccessToken,
    DateTimeOffset AccessTokenExpiresAt,
    string RefreshCredential,
    DateTimeOffset RefreshCredentialExpiresAt);

public sealed record RegistrationContextResponse(
    string RegistrationId,
    string DocumentId,
    string GrantReference,
    string PolicyDigest,
    string RegistrationContextDigest,
    string WrappingKeyId,
    string WrappingAlgorithm,
    string WrappingPublicKey,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt);

public sealed record MutationReceiptResponse(string ReceiptId, string State);

public sealed record ReleaseResponse(
    string ReleaseSessionId,
    string ReleaseMaterial,
    DateTimeOffset ExpiresAt, string? WrappingKeyId = null, string? WrappingAlgorithm = null);

public sealed record DocumentStatusResponse(
    string DocumentId,
    string State,
    string DeliveryState,
    DateTimeOffset? ExpiresAt,
    bool OneOpen);
