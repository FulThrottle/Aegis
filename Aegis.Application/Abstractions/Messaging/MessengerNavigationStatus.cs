namespace Aegis.Application.Abstractions.Messaging;

public enum MessengerNavigationStatus
{
    Unknown = 0,
    Succeeded = 1,
    Blocked = 2,
    External = 3,
    Cancelled = 4,
    InternalError = 5,
    NotImplemented = 6
}
