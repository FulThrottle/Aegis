using Aegis.Domain.Cryptography;

namespace Aegis.Application.Abstractions.Cryptography;

public sealed record EncryptionRequest(
    byte[] Plaintext,
    byte[] KeyMaterial,
    KeyId KeyId,
    EncryptionPolicy Policy,
    IReadOnlyDictionary<string, string>? Metadata = null);
