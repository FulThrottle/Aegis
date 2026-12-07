namespace Aegis.Application.Abstractions.Authentication;

public sealed record AuthenticationResult(
    AuthenticationStatus Status,
    string? FailureReason = null)
{
    public bool Succeeded => Status == AuthenticationStatus.Succeeded;

    public static AuthenticationResult Success() => new(AuthenticationStatus.Succeeded);

    public static AuthenticationResult Unavailable(string? failureReason = null) =>
        new(AuthenticationStatus.WindowsHelloUnavailable, failureReason);

    public static AuthenticationResult Failed(string? failureReason = null) =>
        new(AuthenticationStatus.Failed, failureReason);

    public static AuthenticationResult Cancelled(string? failureReason = null) =>
        new(AuthenticationStatus.Cancelled, failureReason);
}
