using System.Buffers;
using System.Text;

namespace Aegis.Presentation.ViewModels.Shell;

// Encodes directly into owned UTF-8 storage: no full plaintext/HTML string or pooled chars.
public static class PreviewHtmlEncoder
{
    private const string Prefix = "<!doctype html><meta charset=utf-8><title>Перегляд</title>" +
        "<style>body{margin:24px;color:#172033;background:#fff;font:16px Consolas,monospace}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style><pre>";
    private const string Suffix = "</pre>";

    public static byte[] Encode(ReadOnlySpan<char> text)
    {
        var length = checked(Encoding.UTF8.GetByteCount(Prefix) + EncodedLength(text) + Encoding.UTF8.GetByteCount(Suffix));
        var result = new byte[length];
        try
        {
            var position = Encoding.UTF8.GetBytes(Prefix.AsSpan(), result);
            while (!text.IsEmpty)
            {
                var entity = Entity(text[0]);
                if (entity is not null)
                {
                    position += Encoding.UTF8.GetBytes(entity.AsSpan(), result.AsSpan(position));
                    text = text[1..];
                }
                else
                {
                    var status = Rune.DecodeFromUtf16(text, out var rune, out var consumed);
                    if (status != OperationStatus.Done) { rune = Rune.ReplacementChar; consumed = 1; }
                    position += rune.EncodeToUtf8(result.AsSpan(position));
                    text = text[consumed..];
                }
            }
            Encoding.UTF8.GetBytes(Suffix.AsSpan(), result.AsSpan(position));
            return result;
        }
        catch { Array.Clear(result); throw; }
    }

    private static int EncodedLength(ReadOnlySpan<char> text)
    {
        var length = 0;
        while (!text.IsEmpty)
        {
            var entity = Entity(text[0]);
            if (entity is not null) { length = checked(length + entity.Length); text = text[1..]; }
            else
            {
                var status = Rune.DecodeFromUtf16(text, out var rune, out var consumed);
                if (status != OperationStatus.Done) { rune = Rune.ReplacementChar; consumed = 1; }
                length = checked(length + rune.Utf8SequenceLength);
                text = text[consumed..];
            }
        }
        return length;
    }

    private static string? Entity(char value) => value switch
    {
        '&' => "&amp;", '<' => "&lt;", '>' => "&gt;", '"' => "&quot;", '\'' => "&#39;", _ => null
    };
}
