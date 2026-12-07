using Aegis.Domain.Cryptography;

namespace Aegis.Domain.Documents;

public sealed record SecureDocumentDescriptor(
    SecureDocumentMetadata Metadata,
    DocumentLifecycleState LifecycleState,
    DocumentAccessPolicy AccessPolicy,
    EncryptionPolicy? EncryptionPolicy = null);
