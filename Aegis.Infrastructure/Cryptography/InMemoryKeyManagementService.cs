using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Cryptography;

namespace Aegis.Infrastructure.Cryptography;

/// <summary>
/// Development/testing-only key registry. It keeps plaintext key material in memory only and does not persist it.
/// </summary>
public sealed class InMemoryKeyManagementService : IKeyManagementService
{
    private const int Aes256KeySizeBits = 256;
    private const int Aes256KeySizeBytes = 32;

    private readonly ISecureRandomProvider _secureRandomProvider;
    private readonly Dictionary<KeyScope, KeyId> _activeKeys = [];
    private readonly Dictionary<KeyId, StoredDevelopmentKey> _keys = [];
    private readonly object _syncRoot = new();

    public InMemoryKeyManagementService()
        : this(new DotNetSecureRandomProvider())
    {
    }

    public InMemoryKeyManagementService(ISecureRandomProvider secureRandomProvider)
    {
        _secureRandomProvider = secureRandomProvider;
    }

    public Task<KeyManagementResult> CreateKeyAsync(CreateKeyRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        if (!IsSupportedAlgorithm(request.AlgorithmName))
        {
            return Task.FromResult(KeyManagementResult.UnsupportedAlgorithm("Only AES-256-GCM keys are supported."));
        }

        if (request.KeySizeInBits != Aes256KeySizeBits)
        {
            return Task.FromResult(KeyManagementResult.InvalidRequest("AES-256-GCM requires a 256-bit key."));
        }

        var keyMaterial = _secureRandomProvider.GetBytes(Aes256KeySizeBytes);
        if (keyMaterial.Length != Aes256KeySizeBytes)
        {
            return Task.FromResult(KeyManagementResult.InvalidRequest("Secure random provider returned invalid key material length."));
        }

        var keyId = new KeyId(Guid.NewGuid().ToString("N"));
        var storedKey = new StoredDevelopmentKey(
            keyId,
            request.Scope,
            request.AlgorithmName,
            keyMaterial);

        lock (_syncRoot)
        {
            RotateCurrentActiveKey(request.Scope);
            _keys[keyId] = storedKey;
            _activeKeys[request.Scope] = keyId;
        }

        return Task.FromResult(KeyManagementResult.Success(storedKey.ToHandle()));
    }

    public Task<KeyManagementResult> GetActiveKeyAsync(KeyScope scope, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (_syncRoot)
        {
            return Task.FromResult(
                _activeKeys.TryGetValue(scope, out var keyId) && _keys.TryGetValue(keyId, out var storedKey)
                    ? KeyManagementResult.Success(storedKey.ToHandle())
                    : KeyManagementResult.NotFound(scope, "No active development key exists for the requested scope."));
        }
    }

    public Task<KeyManagementResult> RotateKeyAsync(KeyScope scope, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        AlgorithmName algorithmName;

        lock (_syncRoot)
        {
            algorithmName = _activeKeys.TryGetValue(scope, out var currentKeyId) && _keys.TryGetValue(currentKeyId, out var currentKey)
                ? currentKey.AlgorithmName
                : AlgorithmName.Aes256Gcm;
        }

        return CreateKeyAsync(new CreateKeyRequest(scope, algorithmName), cancellationToken);
    }

    private void RotateCurrentActiveKey(KeyScope scope)
    {
        if (_activeKeys.TryGetValue(scope, out var currentKeyId) && _keys.TryGetValue(currentKeyId, out var currentKey))
        {
            currentKey.LifecycleState = KeyLifecycleState.Rotated;
        }
    }

    private static bool IsSupportedAlgorithm(AlgorithmName algorithmName) =>
        string.Equals(algorithmName.Value, AlgorithmName.Aes256Gcm.Value, StringComparison.Ordinal);

    private sealed class StoredDevelopmentKey
    {
        private readonly byte[] _keyMaterial;

        public StoredDevelopmentKey(
            KeyId keyId,
            KeyScope scope,
            AlgorithmName algorithmName,
            byte[] keyMaterial)
        {
            KeyId = keyId;
            Scope = scope;
            AlgorithmName = algorithmName;
            _keyMaterial = keyMaterial.ToArray();
            LifecycleState = KeyLifecycleState.Active;
        }

        public KeyId KeyId { get; }

        public KeyScope Scope { get; }

        public AlgorithmName AlgorithmName { get; }

        public KeyLifecycleState LifecycleState { get; set; }

        public KeyHandle ToHandle() =>
            new(KeyId, Scope, AlgorithmName, LifecycleState, _keyMaterial);
    }
}
