using System.Security.Cryptography;

namespace Aegis.Infrastructure.SecureFiles;

public sealed class ZeroingReadOnlyMemoryStream : MemoryStream
{
    private readonly byte[] _buffer;
    private bool _cleared;

    public ZeroingReadOnlyMemoryStream(byte[] buffer) : base(buffer, writable: false)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        _buffer = buffer;
    }

    protected override void Dispose(bool disposing)
    {
        if (!_cleared)
        {
            CryptographicOperations.ZeroMemory(_buffer);
            _cleared = true;
        }

        base.Dispose(disposing);
    }
}
