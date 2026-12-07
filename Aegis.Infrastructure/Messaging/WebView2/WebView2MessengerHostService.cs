using Aegis.Application.Abstractions.Messaging;
using Aegis.Domain.Messaging;

namespace Aegis.Infrastructure.Messaging.WebView2;

public sealed class WebView2MessengerHostService : IMessengerHostService
{
    private readonly IMessengerConfigurationProvider _configurationProvider;
    private readonly IExternalLinkPolicy _externalLinkPolicy;

    public WebView2MessengerHostService(
        IMessengerConfigurationProvider configurationProvider,
        IExternalLinkPolicy externalLinkPolicy)
    {
        _configurationProvider = configurationProvider;
        _externalLinkPolicy = externalLinkPolicy;
    }

    public async Task<MessengerHostStatus> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        var result = await _configurationProvider.GetConfigurationAsync(cancellationToken);

        return result.Succeeded && result.Configuration is not null
            ? new MessengerHostStatus(MessengerAvailabilityState.Available, "Element Web host is configured.")
            : new MessengerHostStatus(
                MessengerAvailabilityState.Misconfigured,
                result.FailureReason ?? "Element Web endpoint configuration is unavailable.");
    }

    public async Task<MessengerNavigationResult> NavigateAsync(
        MessengerNavigationRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var status = await GetStatusAsync(cancellationToken);
        if (status.AvailabilityState != MessengerAvailabilityState.Available)
        {
            return MessengerNavigationResult.InternalError(status.Message);
        }

        var decision = _externalLinkPolicy.Evaluate(request.TargetUri);
        return decision.Decision switch
        {
            ExternalNavigationDecision.AllowInternal => MessengerNavigationResult.Success(),
            ExternalNavigationDecision.OpenExternally => MessengerNavigationResult.External(decision.Reason),
            _ => MessengerNavigationResult.Blocked(decision.Reason)
        };
    }
}
