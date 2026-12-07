using Aegis.Application.Abstractions.Documents;

namespace Aegis.Infrastructure.Documents;

public sealed class SecureDocumentViewerAdapter : IDocumentViewerAdapter
{
    public Task<OpenSecureDocumentResult> OpenPreviewAsync(
        DocumentPreviewSession session,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        cancellationToken.ThrowIfCancellationRequested();

        return Task.FromResult(OpenSecureDocumentResult.NotImplemented("Secure document viewer adapter is not implemented yet."));
    }
}
