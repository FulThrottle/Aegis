namespace Aegis.Application.Abstractions.Documents;

// Owns the preview characters. Never lends its storage to ArrayPool or creates a string.
public sealed class DocumentTextBuffer : IDisposable
{
    public const int MaximumLength = 2_000_000;
    private char[] _buffer = new char[4096];
    private int _length;
    private bool _disposed;
    public ReadOnlyMemory<char> Memory => _buffer.AsMemory(0, _length);
    public int Length => _length;

    public void Append(ReadOnlySpan<char> value)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var required = checked(_length + value.Length);
        if (required > MaximumLength) throw new InvalidDataException("Preview character limit exceeded.");
        if (required > _buffer.Length)
        {
            var replacement = new char[Math.Min(MaximumLength, Math.Max(required, _buffer.Length * 2))];
            _buffer.AsSpan(0, _length).CopyTo(replacement);
            Array.Clear(_buffer);
            _buffer = replacement;
        }
        value.CopyTo(_buffer.AsSpan(_length));
        _length = required;
    }

    public void Dispose()
    {
        if (_disposed) return;
        Array.Clear(_buffer);
        _buffer = Array.Empty<char>();
        _length = 0;
        _disposed = true;
    }
}
