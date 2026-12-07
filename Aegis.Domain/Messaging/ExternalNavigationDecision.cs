namespace Aegis.Domain.Messaging;

public enum ExternalNavigationDecision
{
    Unknown = 0,
    AllowInternal = 1,
    Block = 2,
    OpenExternally = 3
}
