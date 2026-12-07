using Aegis.Domain.Cryptography;

namespace Aegis.Application.Abstractions.Documents;

public sealed class EncryptedDocumentPayload
{
    private readonly byte[] _ciphertext;
    private readonly byte[] _nonce;
    private readonly byte[] _authenticationTag;

    public EncryptedDocumentPayload(
        byte[] ciphertext,
        byte[] nonce,
        byte[] authenticationTag,
        KeyId keyId,
        EncryptedPayloadVersion payloadVersion,
        AlgorithmName algorithmName)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        ArgumentNullException.ThrowIfNull(nonce);
        ArgumentNullException.ThrowIfNull(authenticationTag);

        _ciphertext = ciphertext.ToArray();
        _nonce = nonce.ToArray();
        _authenticationTag = authenticationTag.ToArray();
        KeyId = keyId;
        PayloadVersion = payloadVersion;
        AlgorithmName = algorithmName;
    }

    public byte[] Ciphertext => _ciphertext.ToArray();

    public byte[] Nonce => _nonce.ToArray();

    public byte[] AuthenticationTag => _authenticationTag.ToArray();

    public KeyId KeyId { get; }

    public EncryptedPayloadVersion PayloadVersion { get; }

    public AlgorithmName AlgorithmName { get; }
}
