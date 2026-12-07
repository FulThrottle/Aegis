using Aegis.Domain.Cryptography;
using Aegis.Domain.Messaging;

namespace Aegis.Application.Abstractions.Cryptography;

public sealed class RecipientKeyEnvelope
{
    private readonly byte[] _wrappedKeyMaterial;

    public RecipientKeyEnvelope(
        RecipientId recipientId,
        RecipientKeyId recipientKeyId,
        KeyId documentKeyId,
        AlgorithmName wrappingAlgorithm,
        byte[] wrappedKeyMaterial)
    {
        ArgumentNullException.ThrowIfNull(wrappedKeyMaterial);
        if (wrappedKeyMaterial.Length == 0)
            throw new ArgumentException("Wrapped key material cannot be empty.", nameof(wrappedKeyMaterial));
        RecipientId = recipientId;
        RecipientKeyId = recipientKeyId;
        DocumentKeyId = documentKeyId;
        WrappingAlgorithm = wrappingAlgorithm;
        _wrappedKeyMaterial = wrappedKeyMaterial.ToArray();
    }

    public RecipientId RecipientId { get; }
    public RecipientKeyId RecipientKeyId { get; }
    public KeyId DocumentKeyId { get; }
    public AlgorithmName WrappingAlgorithm { get; }
    public byte[] WrappedKeyMaterial => _wrappedKeyMaterial.ToArray();
}
