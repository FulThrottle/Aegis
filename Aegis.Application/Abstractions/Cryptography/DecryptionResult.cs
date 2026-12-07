namespace Aegis.Application.Abstractions.Cryptography;

public sealed record DecryptionResult(
    DecryptionStatus Status,
    byte[]? Plaintext = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == DecryptionStatus.Succeeded;

    public static DecryptionResult Success(byte[] plaintext) => new(DecryptionStatus.Succeeded, plaintext);

    public static DecryptionResult NotImplemented(string? failureReason = null) =>
        new(DecryptionStatus.NotImplemented, FailureReason: failureReason);

    public static DecryptionResult Unsupported(string? failureReason = null) =>
        new(DecryptionStatus.UnsupportedAlgorithm, FailureReason: failureReason);

    public static DecryptionResult InvalidKey(string? failureReason = null) =>
        new(DecryptionStatus.InvalidKey, FailureReason: failureReason);

    public static DecryptionResult InvalidPayload(string? failureReason = null) =>
        new(DecryptionStatus.InvalidPayload, FailureReason: failureReason);

    public static DecryptionResult Cancelled(string? failureReason = null) =>
        new(DecryptionStatus.Cancelled, FailureReason: failureReason);

    public static DecryptionResult AuthenticationFailed(string? failureReason = null) =>
        new(DecryptionStatus.AuthenticationFailed, FailureReason: failureReason);

    public static DecryptionResult InternalError(string? failureReason = null) =>
        new(DecryptionStatus.InternalError, FailureReason: failureReason);
}
