namespace Aegis.Application.Abstractions.Authentication;

public interface ISessionState
{
    bool IsAuthenticated { get; }

    DateTimeOffset? AuthenticatedAt { get; }

    void MarkAuthenticated(DateTimeOffset authenticatedAt);

    void Clear();
}
