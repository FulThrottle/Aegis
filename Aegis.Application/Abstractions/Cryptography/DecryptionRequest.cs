using Aegis.Domain.Cryptography;

namespace Aegis.Application.Abstractions.Cryptography;

public sealed record DecryptionRequest(
    byte[] Ciphertext,
    byte[] Nonce,
    byte[] AuthenticationTag,
    byte[] KeyMaterial,
    KeyId KeyId,
    EncryptedPayloadVersion PayloadVersion,
    AlgorithmName AlgorithmName,
    IReadOnlyDictionary<string, string>? Metadata = null);
