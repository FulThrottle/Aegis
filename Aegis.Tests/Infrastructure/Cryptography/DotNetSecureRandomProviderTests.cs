using Aegis.Infrastructure.Cryptography;

namespace Aegis.Tests.Infrastructure.Cryptography;

[TestClass]
public sealed class DotNetSecureRandomProviderTests
{
    [TestMethod]
    public void GetBytes_ReturnsRequestedLength()
    {
        var provider = new DotNetSecureRandomProvider();

        var bytes = provider.GetBytes(32);

        Assert.HasCount(32, bytes);
    }

    [TestMethod]
    public void GetBytes_ReturnsDifferentBuffersAcrossRepeatedCalls()
    {
        var provider = new DotNetSecureRandomProvider();

        var first = provider.GetBytes(32);
        var second = provider.GetBytes(32);

        CollectionAssert.AreNotEqual(first, second);
    }
}
