using Aegis.Domain.Documents;

namespace Aegis.Application.Abstractions.Documents;

public sealed record OpenSecureDocumentRequest(
    DocumentId DocumentId,
    DocumentAccessPolicy AccessPolicy)
{
    public SecureDocumentDescriptor? Descriptor { get; init; }

    public EncryptedDocumentPayload? EncryptedPayload { get; init; }
}
