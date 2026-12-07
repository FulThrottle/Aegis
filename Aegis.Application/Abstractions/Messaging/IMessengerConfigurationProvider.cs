namespace Aegis.Application.Abstractions.Messaging;

public interface IMessengerConfigurationProvider
{
    Task<MessengerConfigurationResult> GetConfigurationAsync(CancellationToken cancellationToken = default);
}
