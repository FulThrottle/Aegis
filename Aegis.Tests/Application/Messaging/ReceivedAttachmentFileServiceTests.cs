using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Abstractions.Messaging;
using Aegis.Application.Messaging;
using Aegis.Domain.Messaging;

namespace Aegis.Tests.Application.Messaging;

[TestClass]
public sealed class ReceivedAttachmentFileServiceTests
{
    [TestMethod]
    public async Task OpenAsync_MissingLocalProfileDoesNotReadAttachment()
    {
        var reader = new FakeReader();
        var service = new ReceivedAttachmentFileService(reader,
            new FakeProfileProvider(new(LocalRecipientProfileStatus.NotConfigured, FailureReason: "missing")),
            new FakeReceivedService());

        var result = await service.OpenAsync("message.aegis");

        Assert.AreEqual(OpenSecureDocumentStatus.AccessDenied, result.Status);
        Assert.AreEqual(0, reader.CallCount);
    }

    [TestMethod]
    public async Task OpenAsync_UsesOnlyProtectedLocalProfileIdentity()
    {
        var profile = new LocalRecipientProfile(new RecipientId("@local:cryptor.zt"), new RecipientKeyId("local-cert"));
        var received = new FakeReceivedService();
        var service = new ReceivedAttachmentFileService(new FakeReader(),
            new FakeProfileProvider(new(LocalRecipientProfileStatus.Succeeded, profile)), received);

        await service.OpenAsync("message.aegis");

        Assert.AreEqual(profile.RecipientId, received.Request!.LocalRecipientId);
        Assert.AreEqual(profile.RecipientKeyId, received.Request.LocalRecipientKeyId);
    }

    private sealed class FakeReader : IAttachmentContentReader
    {
        public int CallCount { get; private set; }
        public Task<AttachmentContentReadResult> ReadAsync(string path, CancellationToken cancellationToken = default)
        { CallCount++; return Task.FromResult(new AttachmentContentReadResult([1, 2, 3])); }
    }

    private sealed class FakeProfileProvider(LocalRecipientProfileResult result) : ILocalRecipientProfileProvider
    {
        public Task<LocalRecipientProfileResult> GetAsync(CancellationToken cancellationToken = default) => Task.FromResult(result);
        public Task<LocalRecipientProfileResult> ConfigureAsync(RecipientId recipientId, RecipientKeyId recipientKeyId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class FakeReceivedService : IReceivedAttachmentService
    {
        public OpenReceivedAttachmentRequest? Request { get; private set; }
        public Task<OpenSecureDocumentResult> OpenAsync(OpenReceivedAttachmentRequest request, CancellationToken cancellationToken = default)
        { Request = request; return Task.FromResult(OpenSecureDocumentResult.AccessDenied("test")); }
    }
}
