using System.Buffers.Binary;
using System.Text;
using Aegis.Domain.Documents;

namespace Aegis.Infrastructure.SecureFiles;

public sealed record InnerDocumentPayload(DocumentName DocumentName, DocumentContentType ContentType, byte[] Content);

public enum InnerDocumentPayloadStatus
{
    Succeeded,
    InvalidLength,
    InvalidMagic,
    UnsupportedSchema,
    InvalidUtf8,
    InvalidDocumentName,
    UnsupportedContentType,
    TrailingOrTruncatedData
}

public sealed record InnerDocumentPayloadReadResult(
    InnerDocumentPayloadStatus Status,
    InnerDocumentPayload? Payload = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == InnerDocumentPayloadStatus.Succeeded && Payload is not null;
}

public sealed class InnerDocumentPayloadCodec
{
    public const int MaximumDocumentNameBytes = 255;
    public const int MaximumContentTypeBytes = 128;
    private const byte SchemaVersion = 1;
    private static readonly byte[] Magic = "AEGIS-INNER\0"u8.ToArray();
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public byte[] Write(InnerDocumentPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ValidateDocumentName(payload.DocumentName.Value);
        if (!IsSupported(payload.ContentType))
        {
            throw new ArgumentException("Only TXT, PDF, DOCX, and XLSX are supported by inner schema 1.", nameof(payload));
        }

        ArgumentNullException.ThrowIfNull(payload.Content);
        if (payload.ContentType == DocumentContentType.PlainText) _ = StrictUtf8.GetCharCount(payload.Content);
        var nameBytes = StrictUtf8.GetBytes(payload.DocumentName.Value);
        var contentTypeBytes = Encoding.ASCII.GetBytes(payload.ContentType.Value);
        if (nameBytes.Length is < 1 or > MaximumDocumentNameBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(payload), "Document name is outside the inner schema limit.");
        }

        var output = GC.AllocateUninitializedArray<byte>(
            Magic.Length + 1 + 2 + nameBytes.Length + 2 + contentTypeBytes.Length + 8 + payload.Content.Length);
        var offset = 0;
        Magic.CopyTo(output, offset);
        offset += Magic.Length;
        output[offset++] = SchemaVersion;
        BinaryPrimitives.WriteUInt16BigEndian(output.AsSpan(offset, 2), checked((ushort)nameBytes.Length));
        offset += 2;
        nameBytes.CopyTo(output, offset);
        offset += nameBytes.Length;
        BinaryPrimitives.WriteUInt16BigEndian(output.AsSpan(offset, 2), checked((ushort)contentTypeBytes.Length));
        offset += 2;
        contentTypeBytes.CopyTo(output, offset);
        offset += contentTypeBytes.Length;
        BinaryPrimitives.WriteUInt64BigEndian(output.AsSpan(offset, 8), checked((ulong)payload.Content.Length));
        offset += 8;
        payload.Content.CopyTo(output, offset);
        return output;
    }

    public InnerDocumentPayloadReadResult Read(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        var minimumLength = Magic.Length + 1 + 2 + 1 + 2 + 1 + 8;
        if (bytes.Length < minimumLength)
        {
            return new(InnerDocumentPayloadStatus.InvalidLength);
        }

        var span = bytes.AsSpan();
        if (!span[..Magic.Length].SequenceEqual(Magic))
        {
            return new(InnerDocumentPayloadStatus.InvalidMagic);
        }

        var offset = Magic.Length;
        if (span[offset++] != SchemaVersion)
        {
            return new(InnerDocumentPayloadStatus.UnsupportedSchema);
        }

        var nameLength = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(offset, 2));
        offset += 2;
        if (nameLength is < 1 or > MaximumDocumentNameBytes || offset + nameLength + 2 > bytes.Length)
        {
            return new(InnerDocumentPayloadStatus.InvalidLength);
        }

        string documentName;
        try
        {
            documentName = StrictUtf8.GetString(span.Slice(offset, nameLength));
        }
        catch (DecoderFallbackException)
        {
            return new(InnerDocumentPayloadStatus.InvalidUtf8);
        }
        offset += nameLength;

        var contentTypeLength = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(offset, 2));
        offset += 2;
        if (contentTypeLength is < 1 or > MaximumContentTypeBytes || offset + contentTypeLength + 8 > bytes.Length)
        {
            return new(InnerDocumentPayloadStatus.InvalidLength);
        }

        string contentType;
        try
        {
            contentType = StrictUtf8.GetString(span.Slice(offset, contentTypeLength));
        }
        catch (DecoderFallbackException)
        {
            return new(InnerDocumentPayloadStatus.InvalidUtf8);
        }
        offset += contentTypeLength;
        var mappedContentType = Map(contentType);
        if (mappedContentType == DocumentContentType.Unknown)
        {
            return new(InnerDocumentPayloadStatus.UnsupportedContentType);
        }

        var contentLength = BinaryPrimitives.ReadUInt64BigEndian(span.Slice(offset, 8));
        offset += 8;
        if (contentLength > int.MaxValue || (ulong)(bytes.Length - offset) != contentLength)
        {
            return new(InnerDocumentPayloadStatus.TrailingOrTruncatedData);
        }

        try
        {
            ValidateDocumentName(documentName);
            var contentSpan = span.Slice(offset, (int)contentLength);
            if (mappedContentType == DocumentContentType.PlainText) _ = StrictUtf8.GetCharCount(contentSpan);
            var content = contentSpan.ToArray();
            return new(
                InnerDocumentPayloadStatus.Succeeded,
                new InnerDocumentPayload(new DocumentName(documentName), mappedContentType, content));
        }
        catch (DecoderFallbackException)
        {
            return new(InnerDocumentPayloadStatus.InvalidUtf8);
        }
        catch (ArgumentException)
        {
            return new(InnerDocumentPayloadStatus.InvalidDocumentName);
        }
    }

    private static void ValidateDocumentName(string value)
    {
        if (string.IsNullOrWhiteSpace(value)
            || value is "." or ".."
            || !value.IsNormalized(NormalizationForm.FormC)
            || value.Any(character => char.IsControl(character) || character is '/' or '\\' or ':'))
        {
            throw new ArgumentException("Document name must be a normalized leaf filename without path or control characters.", nameof(value));
        }
    }

    private static bool IsSupported(DocumentContentType contentType) =>
        contentType == DocumentContentType.PlainText ||
        contentType == DocumentContentType.Pdf ||
        contentType == DocumentContentType.Docx ||
        contentType == DocumentContentType.Xlsx;

    private static DocumentContentType Map(string value)
    {
        if (string.Equals(value, DocumentContentType.PlainText.Value, StringComparison.Ordinal)) return DocumentContentType.PlainText;
        if (string.Equals(value, DocumentContentType.Pdf.Value, StringComparison.Ordinal)) return DocumentContentType.Pdf;
        if (string.Equals(value, DocumentContentType.Docx.Value, StringComparison.Ordinal)) return DocumentContentType.Docx;
        if (string.Equals(value, DocumentContentType.Xlsx.Value, StringComparison.Ordinal)) return DocumentContentType.Xlsx;
        return DocumentContentType.Unknown;
    }
}
