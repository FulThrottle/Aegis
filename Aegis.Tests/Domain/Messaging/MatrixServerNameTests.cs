using Aegis.Domain.Messaging;

namespace Aegis.Tests.Domain.Messaging;

[TestClass]
public sealed class MatrixServerNameTests
{
    [TestMethod]
    public void Constructor_RejectsEmptyOrWhitespaceValues()
    {
        foreach (var value in new[] { string.Empty, " ", "\t" })
        {
            Assert.ThrowsExactly<ArgumentException>(() => new MatrixServerName(value));
        }
    }
}
