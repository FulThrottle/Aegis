namespace Aegis.Application.Abstractions.Documents;

public interface ISecureDocumentService
{
    Task<OpenSecureDocumentResult> OpenForViewingAsync(
        OpenSecureDocumentRequest request,
        CancellationToken cancellationToken = default);

    Task<OpenSecureDocumentResult> OpenAsync(
        OpenSecureDocumentRequest request,
        CancellationToken cancellationToken = default);

    Task<PrepareDocumentResult> PrepareAsync(
        PrepareDocumentRequest request,
        CancellationToken cancellationToken = default);
}
