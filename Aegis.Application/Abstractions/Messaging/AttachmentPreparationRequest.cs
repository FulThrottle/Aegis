using Aegis.Domain.Documents;

namespace Aegis.Application.Abstractions.Messaging;

public sealed record AttachmentPreparationRequest(
    string SourcePath,
    DocumentAccessPolicy AccessPolicy);
