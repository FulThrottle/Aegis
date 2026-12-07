using Aegis.Domain.Cryptography;
using Aegis.Domain.Messaging;

namespace Aegis.Application.Abstractions.Cryptography;

public sealed class WrapKeyForRecipientRequest
{
    private readonly byte[] _documentKeyMaterial;

    public WrapKeyForRecipientRequest(
        RecipientId recipientId,
        RecipientKeyId recipientKeyId,
        KeyId documentKeyId,
        byte[] documentKeyMaterial)
    {
        ArgumentNullException.ThrowIfNull(documentKeyMaterial);
        if (documentKeyMaterial.Length != 32)
            throw new ArgumentException("AES-256 document key material must be exactly 32 bytes.", nameof(documentKeyMaterial));
        RecipientId = recipientId;
        RecipientKeyId = recipientKeyId;
        DocumentKeyId = documentKeyId;
        _documentKeyMaterial = documentKeyMaterial.ToArray();
    }

    public RecipientId RecipientId { get; }
    public RecipientKeyId RecipientKeyId { get; }
    public KeyId DocumentKeyId { get; }
    public byte[] DocumentKeyMaterial => _documentKeyMaterial.ToArray();
}
