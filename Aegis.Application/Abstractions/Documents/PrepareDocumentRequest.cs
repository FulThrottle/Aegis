using Aegis.Domain.Documents;

namespace Aegis.Application.Abstractions.Documents;

public sealed record PrepareDocumentRequest(
    string SourcePath,
    DocumentAccessPolicy AccessPolicy);
