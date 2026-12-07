using Aegis.Application.Abstractions.Documents;
using Aegis.Domain.Documents;

namespace Aegis.Infrastructure.Documents;

public sealed class FileSystemDocumentContentReader : IDocumentContentReader
{
    private readonly IDocumentFormatDetector _formatDetector;

    public FileSystemDocumentContentReader(IDocumentFormatDetector formatDetector)
    {
        _formatDetector = formatDetector;
    }

    public Task<DocumentStreamResult> OpenReadAsync(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return Task.FromResult(DocumentStreamResult.SourceNotFound("Document source file was not found."));
        }

        var contentType = _formatDetector.DetectFromPath(path);
        if (contentType == DocumentContentType.Unknown)
        {
            return Task.FromResult(DocumentStreamResult.Unsupported("Document format is not supported."));
        }

        var fileInfo = new FileInfo(path);
        Stream stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);

        return Task.FromResult(
            DocumentStreamResult.Success(
                stream,
                new DocumentName(fileInfo.Name),
                contentType,
                fileInfo.Length));
    }
}
