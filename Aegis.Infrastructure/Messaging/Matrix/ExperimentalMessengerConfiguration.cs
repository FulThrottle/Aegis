using Aegis.Application.Abstractions.Messaging;
using Aegis.Domain.Messaging;
using Aegis.Infrastructure.Messaging.WebView2;
namespace Aegis.Infrastructure.Messaging.Matrix;
public sealed class ExperimentalMessengerConfiguration
{
    public ExperimentalMessengerConfiguration(MessengerEndpointConfiguration ordinary, string? endpoint = null)
    {
        var uri = new Uri(endpoint ?? "http://localhost:18083");
        if (!uri.IsAbsoluteUri || (uri.IsLoopback && uri.Port == 18080) || !string.IsNullOrEmpty(uri.UserInfo) || uri.AbsolutePath != "/" ||
            !string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment) ||
            !(uri.Scheme == "https" || uri.Scheme == "http" && uri.IsLoopback) ||
            uri.GetLeftPart(UriPartial.Authority) == ordinary.ElementWebUrl.Value.GetLeftPart(UriPartial.Authority))
            throw new ArgumentException("Experimental Element requires its own HTTPS or loopback origin.");
        Endpoint = uri;
        Policy = new DefaultExternalLinkPolicy(new(ordinary.ServerName, ordinary.MatrixBaseUrl, new ElementWebUrl(uri)));
    }
    public Uri Endpoint { get; }
    public IExternalLinkPolicy Policy { get; }
}
