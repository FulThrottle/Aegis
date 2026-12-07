namespace Aegis.Domain.Documents;

public sealed record SecureDocumentMetadata
{
    public SecureDocumentMetadata(
        DocumentId id,
        DocumentName name,
        DocumentContentType contentType,
        long sizeInBytes,
        DateTimeOffset createdAt)
    {
        if (sizeInBytes < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(sizeInBytes), sizeInBytes, "Document size cannot be negative.");
        }

        Id = id;
        Name = name;
        ContentType = contentType;
        SizeInBytes = sizeInBytes;
        CreatedAt = createdAt;
    }

    public DocumentId Id { get; }

    public DocumentName Name { get; }

    public DocumentContentType ContentType { get; }

    public long SizeInBytes { get; }

    public DateTimeOffset CreatedAt { get; }
}
