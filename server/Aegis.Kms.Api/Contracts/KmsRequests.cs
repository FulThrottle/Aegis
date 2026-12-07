namespace Aegis.Kms.Api.Contracts;

public interface IKmsOperationRequest
{
    Guid OperationId { get; }
}

public sealed record ActivationExchangeRequest(
    string ActivationCode,
    string? DeviceLabel,
    Guid OperationId) : IKmsOperationRequest;

public sealed record SessionRefreshRequest(string RefreshCredential, Guid OperationId) : IKmsOperationRequest;

public sealed record BeginDocumentRegistrationRequest(
    string RecipientId,
    int PackageVersion,
    string ContentType,
    long CiphertextLength,
    DateTimeOffset ExpiresAt,
    bool OneOpen,
    Guid OperationId, int? TimeToLiveSeconds = null) : IKmsOperationRequest;

public sealed record EnrollRecipientRequest(string KeyId, string Algorithm, string PublicKey, Guid OperationId) : IKmsOperationRequest;

public sealed record CompleteDocumentRegistrationRequest(
    string RegistrationId,
    string DocumentId,
    string GrantReference,
    string WrappingKeyId,
    string WrappingAlgorithm,
    string WrappedDataKey,
    string PackageDigest,
    string AadDigest,
    string PolicyDigest,
    Guid OperationId) : IKmsOperationRequest;

public sealed record DeliveryUpdateRequest(
    string DocumentId,
    string GrantReference,
    string ReferenceOrFailureCategory,
    Guid OperationId) : IKmsOperationRequest;

public sealed record AuthorizeOpenRequest(
    string DocumentId,
    string GrantReference,
    string PackageDigest,
    string PolicyDigest,
    string RegistrationContextDigest,
    Guid OperationId) : IKmsOperationRequest;

public sealed record RetryReleaseRequest(
    string DocumentId,
    string ReleaseSessionId,
    Guid OperationId) : IKmsOperationRequest;

public sealed record RevokeDocumentRequest(
    string DocumentId,
    string GrantReference,
    string ReasonCategory,
    Guid OperationId) : IKmsOperationRequest;
