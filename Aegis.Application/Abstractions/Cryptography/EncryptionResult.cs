using Aegis.Domain.Cryptography;

namespace Aegis.Application.Abstractions.Cryptography;

public sealed record EncryptionResult(
    EncryptionStatus Status,
    byte[]? Ciphertext = null,
    byte[]? Nonce = null,
    byte[]? AuthenticationTag = null,
    EncryptedPayloadVersion? PayloadVersion = null,
    AlgorithmName? AlgorithmName = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == EncryptionStatus.Succeeded;

    public static EncryptionResult Success(
        byte[] ciphertext,
        byte[] nonce,
        byte[] authenticationTag,
        EncryptedPayloadVersion payloadVersion,
        AlgorithmName algorithmName) =>
        new(EncryptionStatus.Succeeded, ciphertext, nonce, authenticationTag, payloadVersion, algorithmName);

    public static EncryptionResult NotImplemented(string? failureReason = null) =>
        new(EncryptionStatus.NotImplemented, FailureReason: failureReason);

    public static EncryptionResult Unsupported(string? failureReason = null) =>
        new(EncryptionStatus.UnsupportedAlgorithm, FailureReason: failureReason);

    public static EncryptionResult InvalidKey(string? failureReason = null) =>
        new(EncryptionStatus.InvalidKey, FailureReason: failureReason);

    public static EncryptionResult InvalidPayload(string? failureReason = null) =>
        new(EncryptionStatus.InvalidPayload, FailureReason: failureReason);

    public static EncryptionResult Cancelled(string? failureReason = null) =>
        new(EncryptionStatus.Cancelled, FailureReason: failureReason);

    public static EncryptionResult AuthenticationFailed(string? failureReason = null) =>
        new(EncryptionStatus.AuthenticationFailed, FailureReason: failureReason);

    public static EncryptionResult InternalError(string? failureReason = null) =>
        new(EncryptionStatus.InternalError, FailureReason: failureReason);
}
