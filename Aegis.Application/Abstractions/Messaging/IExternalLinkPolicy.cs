namespace Aegis.Application.Abstractions.Messaging;

public interface IExternalLinkPolicy
{
    ExternalLinkDecisionResult Evaluate(Uri targetUri);
}
