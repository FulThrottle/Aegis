using Aegis.Application.Abstractions.Authentication;

namespace Aegis.Infrastructure.Authentication;

public sealed class InMemorySessionState : ISessionState
{
    public bool IsAuthenticated { get; private set; }

    public DateTimeOffset? AuthenticatedAt { get; private set; }

    public void MarkAuthenticated(DateTimeOffset authenticatedAt)
    {
        IsAuthenticated = true;
        AuthenticatedAt = authenticatedAt;
    }

    public void Clear()
    {
        IsAuthenticated = false;
        AuthenticatedAt = null;
    }
}
