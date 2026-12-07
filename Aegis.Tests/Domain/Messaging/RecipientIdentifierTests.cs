using Aegis.Domain.Messaging;

namespace Aegis.Tests.Domain.Messaging;

[TestClass]
public sealed class RecipientIdentifierTests
{
    [TestMethod]
    public void RecipientId_RejectsEmptyAndOversizedValues()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new RecipientId(" "));
        Assert.ThrowsExactly<ArgumentException>(() => new RecipientId(new string('a', 256)));
    }

    [TestMethod]
    public void RecipientKeyId_PreservesValidOpaqueIdentifier()
    {
        var keyId = new RecipientKeyId("device-key:ABC123");
        Assert.AreEqual("device-key:ABC123", keyId.Value);
    }
}
