using Aegis.Domain.Messaging;

namespace Aegis.Application.Abstractions.Messaging;

public sealed record ExternalLinkDecisionResult(
    ExternalNavigationDecision Decision,
    Uri TargetUri,
    string? Reason = null)
{
    public bool IsAllowedInternally => Decision == ExternalNavigationDecision.AllowInternal;
}
