namespace Aegis.Application.Abstractions.Authentication;

public enum AuthenticationStatus
{
    Unknown = 0,
    Succeeded = 1,
    Failed = 2,
    WindowsHelloUnavailable = 3,
    Cancelled = 4
}
