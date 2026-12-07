using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Application.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;

namespace Aegis.Tests.Application.SecureFiles;
[TestClass]
public sealed class ElementProtectedDocumentServiceTests
{
    [TestMethod]
    [DataRow("@other:aegis.localhost", "@recipient:aegis.localhost", 2, 0, true, 15)]
    [DataRow("@sender:aegis.localhost", "@sender:aegis.localhost", 2, 0, true, 15)]
    [DataRow("@sender:aegis.localhost", "@recipient:aegis.localhost", 3, 0, true, 15)]
    [DataRow("@sender:aegis.localhost", "@recipient:aegis.localhost", 2, 1, true, 15)]
    [DataRow("@sender:aegis.localhost", "@recipient:aegis.localhost", 2, 0, false, 15)]
    [DataRow("@sender:aegis.localhost", "@recipient:aegis.localhost", 2, 0, true, 0)]
    [DataRow("@sender:aegis.localhost", "@recipient:aegis.localhost", 2, 0, true, 1441)]
    public async Task InvalidContext_MakesZeroWorkflowCalls(string sender, string recipient, int joined, int invited, bool encrypted, int ttl)
    {
        var workflow = new Workflow(); var service = new ElementProtectedDocumentService(workflow, new Session());
        using var stream = new MemoryStream([1,2,3]);
        var result = await service.PrepareAsync(stream, "document.txt", sender, recipient, joined, invited, encrypted, ttl, true, new("operation"));
        Assert.AreEqual(PrepareProtectedDocumentStatus.InvalidSource, result.Status);
        Assert.AreEqual(0, workflow.Calls);
    }
    [TestMethod]
    [DataRow("document.exe")]
    [DataRow("../document.txt")]
    [DataRow("folder/document.txt")]
    [DataRow("folder\\document.txt")]
    public async Task UnsupportedOrPathName_RejectsBeforeSend(string name)
    {
        var workflow = new Workflow(); var service = new ElementProtectedDocumentService(workflow, new Session());
        using var stream = new MemoryStream([1]);
        var result = await service.PrepareAsync(stream, name, "@sender:aegis.localhost", "@recipient:aegis.localhost", 2, 0, true, 15, true, new("operation"));
        Assert.AreEqual(0, workflow.Calls); Assert.AreEqual(PrepareProtectedDocumentStatus.InvalidSource, result.Status);
    }
    [TestMethod]
    public async Task MissingSession_DoesNotSend()
    {
        var workflow = new Workflow(); var service = new ElementProtectedDocumentService(workflow, new Session { HasActiveSession = false });
        using var stream = new MemoryStream([1]);
        await service.PrepareAsync(stream, "a.txt", "@sender:aegis.localhost", "@recipient:aegis.localhost", 2, 0, true, 15, true, new("operation"));
        Assert.AreEqual(0, workflow.Calls);
    }
    [TestMethod]
    public async Task ValidContext_PreservesStreamRecipientDurationAndOperation()
    {
        var workflow = new Workflow(); var service = new ElementProtectedDocumentService(workflow, new Session());
        using var stream = new MemoryStream([1,2,3]);
        await service.PrepareAsync(stream, "a.pdf", "@sender:aegis.localhost", "@recipient:aegis.localhost", 2, 0, true, 42, false, new("original-operation"));
        Assert.AreEqual(1, workflow.Calls); Assert.AreSame(stream, workflow.Request!.Plaintext);
        Assert.AreEqual(TimeSpan.FromMinutes(42), workflow.Request.AccessPolicy.TimeToLive);
        Assert.IsNull(workflow.Request.AccessPolicy.ExpiresAt); Assert.IsFalse(workflow.Request.AccessPolicy.OneOpen);
        Assert.AreEqual("@recipient:aegis.localhost", workflow.Request.RecipientId);
        Assert.AreEqual("original-operation", workflow.Request.OperationId.Value);
        Assert.AreEqual(DocumentContentType.Pdf, workflow.Request.ContentType);
    }
    private sealed class Session : IKmsSessionManager
    {
        public bool IsConfigured => true; public bool HasActiveSession { get; set; } = true;
        public string? AccountId => "@sender:aegis.localhost";
        public void Clear() { }
        public ValueTask<string?> GetAccessTokenAsync(CancellationToken ct = default) => ValueTask.FromResult<string?>(null);
        public Task<KmsSessionActivationResult> ActivateAsync(string activationCode, string? deviceLabel = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
    private sealed class Workflow : IProtectedFileWorkflow
    {
        public int Calls; public PrepareProtectedDocumentRequest? Request;
        public Task<PrepareProtectedDocumentResult> SendStreamAsync(PrepareProtectedDocumentRequest request, CancellationToken cancellationToken = default)
        { Calls++; Request = request; return Task.FromResult(PrepareProtectedDocumentResult.Failure(PrepareProtectedDocumentStatus.AuthenticationDenied)); }
        public Task<PrepareProtectedDocumentResult> SendAsync(string path, string recipient, DocumentAccessPolicy policy, OperationId op, CancellationToken ct = default) => throw new AssertFailedException("Must not stage plaintext to a file.");
        public Task<OpenProtectedDocumentResult> OpenAsync(string path, OperationId op, CancellationToken ct = default) => throw new NotSupportedException();
    }
}
