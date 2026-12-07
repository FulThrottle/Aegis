namespace Aegis.Application.Abstractions.Documents;

public interface IDocumentPagePreviewService
{
    Task<DocumentPagePreview> RenderPdfAsync(DocumentPreviewSession session, CancellationToken cancellationToken = default);
}

public sealed class DocumentPagePreview(IReadOnlyList<byte[]> pages) : IDisposable
{
    public IReadOnlyList<byte[]> Pages { get; } = pages;
    public void Dispose() { foreach (var page in Pages) Array.Clear(page); }
}
