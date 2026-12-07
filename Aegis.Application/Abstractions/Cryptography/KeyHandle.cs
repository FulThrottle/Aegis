using Aegis.Domain.Cryptography;

namespace Aegis.Application.Abstractions.Cryptography;

public sealed class KeyHandle
{
    private readonly byte[] _keyMaterial;

    public KeyHandle(
        KeyId keyId,
        KeyScope scope,
        AlgorithmName algorithmName,
        KeyLifecycleState lifecycleState,
        byte[] keyMaterial)
    {
        ArgumentNullException.ThrowIfNull(keyMaterial);

        KeyId = keyId;
        Scope = scope;
        AlgorithmName = algorithmName;
        LifecycleState = lifecycleState;
        _keyMaterial = keyMaterial.ToArray();
    }

    public KeyId KeyId { get; }

    public KeyScope Scope { get; }

    public AlgorithmName AlgorithmName { get; }

    public KeyLifecycleState LifecycleState { get; }

    public byte[] KeyMaterial => _keyMaterial.ToArray();
}
