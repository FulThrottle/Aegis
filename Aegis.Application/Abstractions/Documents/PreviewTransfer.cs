using System.Buffers.Binary;
using System.Text;

namespace Aegis.Application.Abstractions.Documents;

// Bounded binary transfer over a private inherited pipe; no document path or text logging.
public sealed class PreviewTransfer : IDisposable
{
    private static readonly UTF8Encoding Utf8 = new(false, true);
    public string Name { get; private init; } = string.Empty;
    public DocumentTextBuffer? Text { get; private init; }
    public DocumentPagePreview? Pages { get; private init; }

    public static async Task WriteAsync(Stream stream, string name, DocumentTextBuffer? text,
        DocumentPagePreview? pages, CancellationToken token)
    {
        var nameBytes = Utf8.GetBytes(name);
        if (nameBytes.Length > 4096) throw new InvalidDataException("Preview name limit exceeded.");
        await WriteInt(stream, 1, token);
        await WriteBlob(stream, nameBytes, token);
        await WriteInt(stream, pages is null ? 1 : 2, token);
        if (pages is null)
        {
            var data = new byte[Utf8.GetByteCount(text is null ? ReadOnlySpan<char>.Empty : text.Memory.Span)];
            try
            {
                if (text is not null) Utf8.GetBytes(text.Memory.Span, data);
                await WriteBlob(stream, data, token);
            }
            finally { Array.Clear(data); text?.Dispose(); }
        }
        else
        {
            if (pages.Pages.Count > 500 || pages.Pages.Sum(p => (long)p.Length) > 128L * 1024 * 1024)
                throw new InvalidDataException("Preview page limit exceeded.");
            await WriteInt(stream, pages.Pages.Count, token);
            foreach (var page in pages.Pages)
            {
                if (page.Length > 16 * 1024 * 1024) throw new InvalidDataException("Preview page size exceeded.");
                await WriteBlob(stream, page, token);
            }
        }
        await stream.FlushAsync(token);
    }

    public static async Task<PreviewTransfer> ReadAsync(Stream stream, CancellationToken token)
    {
        if (await ReadInt(stream, token) != 1) throw new InvalidDataException("Unknown preview protocol.");
        var name = Utf8.GetString(await ReadBlob(stream, 4096, token));
        var kind = await ReadInt(stream, token);
        if (kind == 1)
        {
            var data = await ReadBlob(stream, DocumentTextBuffer.MaximumLength * 4, token);
            char[]? chars = null;
            var text = new DocumentTextBuffer();
            try
            {
                var length = Utf8.GetCharCount(data);
                if (length > DocumentTextBuffer.MaximumLength) throw new InvalidDataException("Preview character limit exceeded.");
                chars = new char[length]; Utf8.GetChars(data, chars); text.Append(chars);
                return new PreviewTransfer { Name = name, Text = text };
            }
            catch { text.Dispose(); throw; }
            finally { Array.Clear(data); if (chars is not null) Array.Clear(chars); }
        }
        if (kind != 2) throw new InvalidDataException("Unknown preview kind.");
        var count = await ReadInt(stream, token);
        if (count is < 0 or > 500) throw new InvalidDataException("Preview page count exceeded.");
        var pages = new List<byte[]>();
        try
        {
            long total = 0;
            for (var i=0; i<count; i++)
            {
                var page = await ReadBlob(stream, 16 * 1024 * 1024, token);
                pages.Add(page);
                if ((total += page.Length) > 128L * 1024 * 1024) throw new InvalidDataException("Preview size exceeded.");
            }
            return new PreviewTransfer { Name = name, Pages = new DocumentPagePreview(pages) };
        }
        catch { foreach (var page in pages) Array.Clear(page); throw; }
    }

    private static async Task WriteInt(Stream stream, int value, CancellationToken token)
    {
        var bytes = new byte[4]; BinaryPrimitives.WriteInt32LittleEndian(bytes, value); await stream.WriteAsync(bytes, token);
    }
    private static async Task<int> ReadInt(Stream stream, CancellationToken token)
    {
        var bytes = new byte[4]; await stream.ReadExactlyAsync(bytes, token); return BinaryPrimitives.ReadInt32LittleEndian(bytes);
    }
    private static async Task WriteBlob(Stream stream, byte[] bytes, CancellationToken token)
    { await WriteInt(stream, bytes.Length, token); await stream.WriteAsync(bytes, token); }
    private static async Task<byte[]> ReadBlob(Stream stream, int maximum, CancellationToken token)
    {
        var length = await ReadInt(stream, token);
        if (length < 0 || length > maximum) throw new InvalidDataException("Preview field limit exceeded.");
        var bytes = new byte[length];
        try { await stream.ReadExactlyAsync(bytes, token); return bytes; }
        catch { Array.Clear(bytes); throw; }
    }
    public void Dispose() { Text?.Dispose(); Pages?.Dispose(); }
}
