using Aegis.Application.Abstractions.Messaging;
using Aegis.Infrastructure.Messaging;

namespace Aegis.Tests.Infrastructure.Messaging;

[TestClass]
public sealed class EncryptedAttachmentHandoffServiceTests
{
    [TestMethod]
    public async Task StageAsync_WritesOnlyPreparedAegisContent()
    {
        var folder = Path.Combine(Path.GetTempPath(), "Aegis.Tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var path = Path.Combine(folder, "message.aegis");
            var attachment = new PreparedAttachment("message.aegis",
                "application/vnd.aegis.secure-document+json", [1, 2, 3]);

            var result = await new EncryptedAttachmentHandoffService().StageAsync(attachment, path);

            Assert.IsTrue(result.Succeeded);
            CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, File.ReadAllBytes(path));
        }
        finally { Directory.Delete(folder, recursive: true); }
    }

    [TestMethod]
    public async Task StageAsync_RejectsNonAegisContentAndDestination()
    {
        var attachment = new PreparedAttachment("notes.txt", "text/plain", [1, 2, 3]);
        var path = Path.Combine(Path.GetTempPath(), "Aegis.Tests", Guid.NewGuid().ToString("N"), "notes.txt");
        var result = await new EncryptedAttachmentHandoffService().StageAsync(attachment, path);
        Assert.IsFalse(result.Succeeded);
        Assert.IsFalse(File.Exists(path));
    }
}
