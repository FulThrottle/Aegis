namespace Aegis.Application.Abstractions.Authentication;

public sealed record ProtectedActionResult(
    ProtectedActionStatus Status,
    AuthenticationStatus? AuthenticationStatus = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == ProtectedActionStatus.Allowed;

    public bool RequiresTermination => Status == ProtectedActionStatus.DeniedTerminateRequired;

    public static ProtectedActionResult Allowed() =>
        new(ProtectedActionStatus.Allowed, Abstractions.Authentication.AuthenticationStatus.Succeeded);

    public static ProtectedActionResult DeniedTerminateRequired(
        AuthenticationStatus authenticationStatus,
        string? failureReason = null) =>
        new(ProtectedActionStatus.DeniedTerminateRequired, authenticationStatus, failureReason);
}
