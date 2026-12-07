using Aegis.Kms.Application.Abstractions;

namespace Aegis.Kms.Application.Keys;

public sealed class WrappedDocumentKey
{
    private readonly byte[] _content;

    public WrappedDocumentKey(string keyId, string algorithm, byte[] content)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        ArgumentException.ThrowIfNullOrWhiteSpace(algorithm);
        ArgumentNullException.ThrowIfNull(content);
        if (content.Length == 0)
        {
            throw new ArgumentException("Wrapped key cannot be empty.", nameof(content));
        }

        KeyId = keyId;
        Algorithm = algorithm;
        _content = content.ToArray();
    }

    public string KeyId { get; }
    public string Algorithm { get; }
    public byte[] Content => _content.ToArray();
}

public sealed record KeyProviderDescriptor(string KeyId, string Algorithm, string PublicKey);

public interface IKeyMaterialLease : IDisposable
{
    ReadOnlyMemory<byte> Material { get; }
    bool IsDisposed { get; }
}

public enum KeyUnwrapStatus
{
    Succeeded,
    InvalidWrappedKey,
    UnsupportedKeyOrAlgorithm,
    ProviderUnavailable
}

public sealed record KeyUnwrapResult(KeyUnwrapStatus Status, IKeyMaterialLease? Lease = null)
{
    public bool Succeeded => Status == KeyUnwrapStatus.Succeeded && Lease is not null;
}

public interface IKmsKeyProvider : IKmsKeyReleaseProvider
{
    ValueTask<KeyProviderDescriptor?> GetDescriptorAsync(CancellationToken cancellationToken = default);

    ValueTask<KeyUnwrapResult> UnwrapAsync(
        WrappedDocumentKey wrappedKey,
        CancellationToken cancellationToken = default);
}

public interface IWrappedDocumentKeyStore
{
    Task<WrappedDocumentKey?> ReadWrappedKeyAsync(
        string documentId,
        CancellationToken cancellationToken = default);
}
