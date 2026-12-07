using Aegis.Domain.Documents;

namespace Aegis.Tests.Domain.Documents;

[TestClass]
public sealed class DocumentNameTests
{
    [TestMethod]
    public void Constructor_RejectsEmptyOrWhitespaceValues()
    {
        foreach (var value in new[] { string.Empty, " ", "\t" })
        {
            Assert.ThrowsExactly<ArgumentException>(() => new DocumentName(value));
        }
    }
}
