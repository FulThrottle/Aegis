namespace Aegis.Domain.Messaging;

public sealed record ExternalNavigationPolicy
{
    public ExternalNavigationPolicy(
        IReadOnlySet<string> allowedHosts,
        ExternalNavigationDecision externalUrlDecision = ExternalNavigationDecision.Block)
    {
        if (allowedHosts.Count == 0)
        {
            throw new ArgumentException("At least one allowed host is required.", nameof(allowedHosts));
        }

        AllowedHosts = allowedHosts;
        ExternalUrlDecision = externalUrlDecision;
    }

    public IReadOnlySet<string> AllowedHosts { get; }

    public ExternalNavigationDecision ExternalUrlDecision { get; }

    public bool AllowsHost(string host) => AllowedHosts.Contains(host);
}
