using Aegis.Domain.Cryptography;

namespace Aegis.Tests.Domain.Cryptography;

[TestClass]
public sealed class AlgorithmNameTests
{
    [TestMethod]
    public void Constructor_RejectsEmptyOrWhitespaceValues()
    {
        foreach (var value in new[] { string.Empty, " ", "\t" })
        {
            Assert.ThrowsExactly<ArgumentException>(() => new AlgorithmName(value));
        }
    }
}
