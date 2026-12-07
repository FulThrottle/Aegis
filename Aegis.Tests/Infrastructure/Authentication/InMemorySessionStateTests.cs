using Aegis.Infrastructure.Authentication;

namespace Aegis.Tests.Infrastructure.Authentication;

[TestClass]
public sealed class InMemorySessionStateTests
{
    [TestMethod]
    public void MarkAuthenticated_UpdatesSessionState()
    {
        var sessionState = new InMemorySessionState();
        var authenticatedAt = DateTimeOffset.UtcNow;

        sessionState.MarkAuthenticated(authenticatedAt);

        Assert.IsTrue(sessionState.IsAuthenticated);
        Assert.AreEqual(authenticatedAt, sessionState.AuthenticatedAt);
    }

    [TestMethod]
    public void Clear_ResetsSessionState()
    {
        var sessionState = new InMemorySessionState();
        sessionState.MarkAuthenticated(DateTimeOffset.UtcNow);

        sessionState.Clear();

        Assert.IsFalse(sessionState.IsAuthenticated);
        Assert.IsNull(sessionState.AuthenticatedAt);
    }
}
