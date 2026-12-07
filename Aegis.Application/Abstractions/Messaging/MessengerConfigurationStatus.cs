namespace Aegis.Application.Abstractions.Messaging;

public enum MessengerConfigurationStatus
{
    Unknown = 0,
    Succeeded = 1,
    Misconfigured = 2,
    Unavailable = 3,
    InternalError = 4
}
