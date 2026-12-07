namespace Aegis.Application.Abstractions.Documents;

public interface IDocumentViewerAdapter
{
    Task<OpenSecureDocumentResult> OpenPreviewAsync(
        DocumentPreviewSession session,
        CancellationToken cancellationToken = default);
}
