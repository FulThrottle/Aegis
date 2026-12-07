using Aegis.Domain.Messaging;

namespace Aegis.Application.Abstractions.Messaging;

public sealed record MessengerConfigurationResult(
    MessengerConfigurationStatus Status,
    MessengerEndpointConfiguration? Configuration = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == MessengerConfigurationStatus.Succeeded;

    public static MessengerConfigurationResult Success(MessengerEndpointConfiguration configuration) =>
        new(MessengerConfigurationStatus.Succeeded, configuration);

    public static MessengerConfigurationResult Misconfigured(string? failureReason = null) =>
        new(MessengerConfigurationStatus.Misconfigured, FailureReason: failureReason);
}
