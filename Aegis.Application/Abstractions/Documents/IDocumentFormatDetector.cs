using Aegis.Domain.Documents;

namespace Aegis.Application.Abstractions.Documents;

public interface IDocumentFormatDetector
{
    DocumentContentType DetectFromPath(string path);
}
