using Aegis.Domain.Cryptography;

namespace Aegis.Application.Abstractions.Cryptography;

public sealed record CreateKeyRequest(
    KeyScope Scope,
    AlgorithmName AlgorithmName,
    int KeySizeInBits = 256);
