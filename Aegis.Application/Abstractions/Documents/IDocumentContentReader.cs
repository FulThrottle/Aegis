namespace Aegis.Application.Abstractions.Documents;

public interface IDocumentContentReader
{
    Task<DocumentStreamResult> OpenReadAsync(string path, CancellationToken cancellationToken = default);
}
