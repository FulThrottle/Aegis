using Aegis.Domain.Cryptography;

namespace Aegis.Application.Abstractions.Cryptography;

public sealed record KeyManagementResult(
    KeyManagementStatus Status,
    KeyId? KeyId = null,
    KeyScope? Scope = null,
    KeyLifecycleState? LifecycleState = null,
    KeyHandle? KeyHandle = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == KeyManagementStatus.Succeeded;

    public static KeyManagementResult Success(KeyHandle keyHandle) =>
        new(
            KeyManagementStatus.Succeeded,
            keyHandle.KeyId,
            keyHandle.Scope,
            keyHandle.LifecycleState,
            keyHandle);

    public static KeyManagementResult Success(KeyId keyId, KeyScope scope, KeyLifecycleState lifecycleState) =>
        new(KeyManagementStatus.Succeeded, keyId, scope, lifecycleState);

    public static KeyManagementResult NotFound(KeyScope scope, string? failureReason = null) =>
        new(KeyManagementStatus.NotFound, Scope: scope, FailureReason: failureReason);

    public static KeyManagementResult UnsupportedAlgorithm(string? failureReason = null) =>
        new(KeyManagementStatus.UnsupportedAlgorithm, FailureReason: failureReason);

    public static KeyManagementResult InvalidRequest(string? failureReason = null) =>
        new(KeyManagementStatus.InvalidRequest, FailureReason: failureReason);

    public static KeyManagementResult NotImplemented(string? failureReason = null) =>
        new(KeyManagementStatus.NotImplemented, FailureReason: failureReason);
}
