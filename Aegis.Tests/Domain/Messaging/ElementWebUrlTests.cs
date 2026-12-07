using Aegis.Domain.Messaging;

namespace Aegis.Tests.Domain.Messaging;

[TestClass]
public sealed class ElementWebUrlTests
{
    [TestMethod]
    public void Constructor_RejectsRelativeUrls()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new ElementWebUrl(new Uri("/element", UriKind.Relative)));
    }

    [TestMethod]
    public void Constructor_RejectsNonHttpSchemes()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new ElementWebUrl(new Uri("file:///tmp/element")));
    }
}
