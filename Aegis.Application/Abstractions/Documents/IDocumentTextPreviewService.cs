namespace Aegis.Application.Abstractions.Documents;

public sealed class DocumentTextPreviewResult : IDisposable
{
    public bool Succeeded { get; }
    public DocumentTextBuffer? Text { get; private set; }
    public string? FailureReason { get; }
    public DocumentTextPreviewResult(bool Succeeded, DocumentTextBuffer? Text = null, string? FailureReason = null)
    {
        this.Succeeded = Succeeded;
        this.Text = Text;
        this.FailureReason = FailureReason;
    }
    public DocumentTextBuffer? DetachText()
    {
        var text = Text;
        Text = null;
        return text;
    }
    public void Dispose() { Text?.Dispose(); Text = null; }
}

public interface IDocumentTextPreviewService
{
    Task<DocumentTextPreviewResult> CreateAsync(DocumentPreviewSession session,
        CancellationToken cancellationToken = default);
}
