using Aegis.Domain.Documents;

namespace Aegis.Application.Abstractions.Messaging;

public sealed record MultiRecipientAttachmentPreparationRequest(
    string SourcePath,
    DocumentAccessPolicy AccessPolicy,
    IReadOnlyCollection<RecipientAttachmentTarget> Recipients);
