using Aegis.Domain.Messaging;

namespace Aegis.Tests.Domain.Messaging;

[TestClass]
public sealed class MatrixBaseUrlTests
{
    [TestMethod]
    public void Constructor_RejectsRelativeUrls()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new MatrixBaseUrl(new Uri("/_matrix", UriKind.Relative)));
    }

    [TestMethod]
    public void Constructor_RejectsNonHttpSchemes()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new MatrixBaseUrl(new Uri("file:///tmp/matrix")));
    }
}
