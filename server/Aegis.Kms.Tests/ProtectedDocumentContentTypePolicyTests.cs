using Aegis.Kms.Application.Registrations;

namespace Aegis.Kms.Tests;

[TestClass]
public sealed class ProtectedDocumentContentTypePolicyTests
{
    [TestMethod]
    [DataRow("text/plain")]
    [DataRow("application/pdf")]
    [DataRow("application/vnd.openxmlformats-officedocument.wordprocessingml.document")]
    [DataRow("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")]
    public void IsSupported_ApprovedDocumentType_ReturnsTrue(string contentType) =>
        Assert.IsTrue(ProtectedDocumentContentTypePolicy.IsSupported(contentType));

    [TestMethod]
    [DataRow("application/octet-stream")]
    [DataRow("application/msword")]
    [DataRow("")]
    public void IsSupported_UnknownOrLegacyType_ReturnsFalse(string contentType) =>
        Assert.IsFalse(ProtectedDocumentContentTypePolicy.IsSupported(contentType));
}
