using Aegis.Domain.Documents;

namespace Aegis.Tests.Domain.Documents;

[TestClass]
public sealed class DocumentAccessPolicyTests
{
    [TestMethod]
    public void Constructor_RejectsNonPositiveTimeToLive()
    {
        foreach (var value in new[] { TimeSpan.Zero, TimeSpan.FromSeconds(-1) })
        {
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new DocumentAccessPolicy(timeToLive: value));
        }
    }

    [TestMethod]
    public void IsExpired_ReturnsTrueWhenExpiresAtIsInThePast()
    {
        var now = DateTimeOffset.UtcNow;
        var policy = new DocumentAccessPolicy(expiresAt: now.AddMinutes(-1));

        Assert.IsTrue(policy.IsExpired(now));
    }
}
