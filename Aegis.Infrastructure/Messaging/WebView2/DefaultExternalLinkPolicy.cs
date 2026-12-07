using Aegis.Application.Abstractions.Messaging;
using Aegis.Domain.Messaging;
namespace Aegis.Infrastructure.Messaging.WebView2;
public sealed class DefaultExternalLinkPolicy : IExternalLinkPolicy
{
    private readonly Uri[] _origins;
    public DefaultExternalLinkPolicy(MessengerEndpointConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        _origins = [configuration.MatrixBaseUrl.Value, configuration.ElementWebUrl.Value];
    }
    public ExternalLinkDecisionResult Evaluate(Uri targetUri)
    {
        ArgumentNullException.ThrowIfNull(targetUri);
        var allowed = targetUri.IsAbsoluteUri && string.IsNullOrEmpty(targetUri.UserInfo) &&
            (targetUri.Scheme == Uri.UriSchemeHttps || targetUri.Scheme == Uri.UriSchemeHttp) &&
            _origins.Any(origin => origin.Scheme.Equals(targetUri.Scheme, StringComparison.OrdinalIgnoreCase) &&
                origin.IdnHost.Equals(targetUri.IdnHost, StringComparison.OrdinalIgnoreCase) && origin.Port == targetUri.Port);
        return new(allowed ? ExternalNavigationDecision.AllowInternal : ExternalNavigationDecision.Block,
            targetUri, allowed ? null : "Navigation outside the configured scheme, host and port is blocked.");
    }
}
