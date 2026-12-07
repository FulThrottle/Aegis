using Aegis.Application.Abstractions.Documents;
using Aegis.Domain.Documents;

namespace Aegis.Infrastructure.Documents;

public sealed class BasicDocumentFormatDetector : IDocumentFormatDetector
{
    public DocumentContentType DetectFromPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return DocumentContentType.Unknown;
        }

        return Path.GetExtension(path).ToLowerInvariant() switch
        {
            ".pdf" => DocumentContentType.Pdf,
            ".txt" => DocumentContentType.PlainText,
            ".docx" => DocumentContentType.Docx,
            ".xlsx" => DocumentContentType.Xlsx,
            _ => DocumentContentType.Unknown
        };
    }
}
