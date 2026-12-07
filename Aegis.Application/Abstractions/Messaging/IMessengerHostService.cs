namespace Aegis.Application.Abstractions.Messaging;

public interface IMessengerHostService
{
    Task<MessengerHostStatus> GetStatusAsync(CancellationToken cancellationToken = default);

    Task<MessengerNavigationResult> NavigateAsync(
        MessengerNavigationRequest request,
        CancellationToken cancellationToken = default);
}
