namespace Aegis.Kms.Application.Registrations;

public enum RegistrationStatus
{
    Succeeded, AlreadyCompleted, InvalidRequest, AccountUnavailable,
    RecipientUnavailable, RegistrationUnavailable, IdempotencyConflict, TemporarilyUnavailable
}

public sealed record BeginRegistrationCommand(
    string SenderAccountId, string RecipientAccountId, DateTimeOffset ExpiresAt, bool OneOpen,
    Guid OperationId, string RequestDigest, string WrappingKeyId, string WrappingAlgorithm, string WrappingPublicKey);

public sealed record RegistrationContext(
    string RegistrationId, string DocumentId, string GrantReference, string PolicyDigest,
    string RegistrationContextDigest, string WrappingKeyId, string WrappingAlgorithm,
    string WrappingPublicKey, DateTimeOffset CreatedAt, DateTimeOffset ExpiresAt);

public sealed record BeginRegistrationResult(RegistrationStatus Status, RegistrationContext? Context = null);

public sealed class CompleteRegistrationCommand
{
    private readonly byte[] _wrappedKey;
    public CompleteRegistrationCommand(string senderAccountId, string registrationId, string documentId,
        string grantReference, string wrappingKeyId, string wrappingAlgorithm, byte[] wrappedKey,
        string packageDigest, string aadDigest, string policyDigest, Guid operationId, string requestDigest)
    {
        SenderAccountId = senderAccountId; RegistrationId = registrationId; DocumentId = documentId;
        GrantReference = grantReference; WrappingKeyId = wrappingKeyId; WrappingAlgorithm = wrappingAlgorithm;
        _wrappedKey = wrappedKey.ToArray(); PackageDigest = packageDigest; AadDigest = aadDigest;
        PolicyDigest = policyDigest; OperationId = operationId; RequestDigest = requestDigest;
    }
    public string SenderAccountId { get; }
    public string RegistrationId { get; }
    public string DocumentId { get; }
    public string GrantReference { get; }
    public string WrappingKeyId { get; }
    public string WrappingAlgorithm { get; }
    public byte[] WrappedKey => _wrappedKey.ToArray();
    public string PackageDigest { get; }
    public string AadDigest { get; }
    public string PolicyDigest { get; }
    public Guid OperationId { get; }
    public string RequestDigest { get; }
}

public sealed record RegistrationMutationResult(RegistrationStatus Status);

public interface IDocumentRegistrationStore
{
    Task<BeginRegistrationResult> BeginAsync(BeginRegistrationCommand command, CancellationToken cancellationToken = default);
    Task<RegistrationMutationResult> CompleteAsync(CompleteRegistrationCommand command, CancellationToken cancellationToken = default);
}
