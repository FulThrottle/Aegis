using System.Security.Cryptography;
using Aegis.Application.Abstractions.Cryptography;

namespace Aegis.Infrastructure.SecureFiles;

public interface IDocumentDataKeyFactory
{
    DocumentDataKeyLease Create();
}

public sealed class DocumentDataKeyFactory : IDocumentDataKeyFactory
{
    private readonly ISecureRandomProvider _random;

    public DocumentDataKeyFactory(ISecureRandomProvider random) => _random = random;

    public DocumentDataKeyLease Create()
    {
        var key = _random.GetBytes(32);
        if (key.Length != 32)
        {
            CryptographicOperations.ZeroMemory(key);
            throw new CryptographicException("Secure random provider returned an invalid DEK length.");
        }

        return new DocumentDataKeyLease(key);
    }
}

public sealed class DocumentDataKeyLease : IDisposable
{
    private byte[]? _key;

    public DocumentDataKeyLease(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != 32)
        {
            throw new ArgumentException("A v3 document DEK must contain exactly 32 bytes.", nameof(key));
        }

        _key = key;
    }

    public bool IsDisposed => _key is null;

    public byte[] DangerousGetKeyMaterial() =>
        _key ?? throw new ObjectDisposedException(nameof(DocumentDataKeyLease));

    public void Dispose()
    {
        if (_key is null)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_key);
        _key = null;
    }
}
