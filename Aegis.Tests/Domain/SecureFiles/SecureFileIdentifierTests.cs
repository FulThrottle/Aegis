using Aegis.Domain.SecureFiles;

namespace Aegis.Tests.Domain.SecureFiles;

[TestClass]
public sealed class SecureFileIdentifierTests
{
    [TestMethod]
    public void OpaqueIdentifiers_RejectEmptyValues()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new GrantReference(" "));
        Assert.ThrowsExactly<ArgumentException>(() => new OperationId(""));
        Assert.ThrowsExactly<ArgumentException>(() => new PolicyDigest(""));
        Assert.ThrowsExactly<ArgumentException>(() => new RegistrationContextDigest(" "));
    }

}
