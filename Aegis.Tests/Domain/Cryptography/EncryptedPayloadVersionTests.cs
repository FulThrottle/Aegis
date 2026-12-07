using Aegis.Domain.Cryptography;

namespace Aegis.Tests.Domain.Cryptography;

[TestClass]
public sealed class EncryptedPayloadVersionTests
{
    [TestMethod]
    public void Constructor_RejectsValuesLessThanOne()
    {
        foreach (var value in new[] { 0, -1 })
        {
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new EncryptedPayloadVersion(value));
        }
    }
}
