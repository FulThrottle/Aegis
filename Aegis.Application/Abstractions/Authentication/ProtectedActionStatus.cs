namespace Aegis.Application.Abstractions.Authentication;

public enum ProtectedActionStatus
{
    Unknown = 0,
    Allowed = 1,
    DeniedTerminateRequired = 2
}
