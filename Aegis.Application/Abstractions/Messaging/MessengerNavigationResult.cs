namespace Aegis.Application.Abstractions.Messaging;

public sealed record MessengerNavigationResult(
    MessengerNavigationStatus Status,
    string? FailureReason = null)
{
    public bool Succeeded => Status == MessengerNavigationStatus.Succeeded;

    public static MessengerNavigationResult Success() =>
        new(MessengerNavigationStatus.Succeeded);

    public static MessengerNavigationResult Blocked(string? failureReason = null) =>
        new(MessengerNavigationStatus.Blocked, failureReason);

    public static MessengerNavigationResult External(string? failureReason = null) =>
        new(MessengerNavigationStatus.External, failureReason);

    public static MessengerNavigationResult InternalError(string? failureReason = null) =>
        new(MessengerNavigationStatus.InternalError, failureReason);

    public static MessengerNavigationResult NotImplemented(string? failureReason = null) =>
        new(MessengerNavigationStatus.NotImplemented, failureReason);
}
