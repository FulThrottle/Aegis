using System.Buffers.Binary;
using System.Text;
using Aegis.Domain.Documents;
using Aegis.Infrastructure.SecureFiles;

namespace Aegis.Tests.Infrastructure.SecureFiles;

[TestClass]
public sealed class InnerDocumentPayloadCodecTests
{
    [TestMethod]
    public void WriteRead_TxtPayload_RoundtripsExactNameTypeAndContent()
    {
        var codec = new InnerDocumentPayloadCodec();
        var content = "Захищений текст"u8.ToArray();

        var encoded = codec.Write(new InnerDocumentPayload(
            new DocumentName("нотатки.txt"),
            DocumentContentType.PlainText,
            content));
        var result = codec.Read(encoded);

        Assert.IsTrue(result.Succeeded);
        Assert.AreEqual(new DocumentName("нотатки.txt"), result.Payload!.DocumentName);
        Assert.AreEqual(DocumentContentType.PlainText, result.Payload.ContentType);
        CollectionAssert.AreEqual(content, result.Payload.Content);
    }

    [TestMethod]
    [DataRow("application/pdf", "report.pdf")]
    [DataRow("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "report.docx")]
    [DataRow("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "report.xlsx")]
    public void WriteRead_BinarySupportedPayload_RoundtripsExactTypeAndBytes(string contentType, string name)
    {
        var codec = new InnerDocumentPayloadCodec();
        var content = new byte[] { 0x00, 0xFF, 0x01, 0x80 };

        var result = codec.Read(codec.Write(new InnerDocumentPayload(
            new DocumentName(name), new DocumentContentType(contentType), content)));

        Assert.IsTrue(result.Succeeded);
        Assert.AreEqual(new DocumentContentType(contentType), result.Payload!.ContentType);
        CollectionAssert.AreEqual(content, result.Payload.Content);
    }

    [TestMethod]
    [DataRow("../secret.txt")]
    [DataRow("folder/file.txt")]
    [DataRow("C:\\secret.txt")]
    [DataRow("bad\0name.txt")]
    public void Write_PathOrControlDocumentName_IsRejected(string name)
    {
        var codec = new InnerDocumentPayloadCodec();

        Assert.ThrowsExactly<ArgumentException>(() => codec.Write(new InnerDocumentPayload(
            new DocumentName(name),
            DocumentContentType.PlainText,
            "text"u8.ToArray())));
    }

    [TestMethod]
    public void Read_UnsupportedSchemaAndContentType_AreRejected()
    {
        var codec = new InnerDocumentPayloadCodec();
        var encoded = codec.Write(new InnerDocumentPayload(
            new DocumentName("notes.txt"),
            DocumentContentType.PlainText,
            "text"u8.ToArray()));
        var schema = encoded.ToArray();
        schema[12] = 2;
        var contentType = encoded.ToArray();
        var nameLength = BinaryPrimitives.ReadUInt16BigEndian(contentType.AsSpan(13, 2));
        var contentTypeOffset = 15 + nameLength + 2;
        Encoding.ASCII.GetBytes("application").CopyTo(contentType, contentTypeOffset);

        Assert.AreEqual(InnerDocumentPayloadStatus.UnsupportedSchema, codec.Read(schema).Status);
        Assert.AreEqual(InnerDocumentPayloadStatus.UnsupportedContentType, codec.Read(contentType).Status);
    }

    [TestMethod]
    public void Read_MismatchedContentLengthAndTrailingBytes_AreRejected()
    {
        var codec = new InnerDocumentPayloadCodec();
        var encoded = codec.Write(new InnerDocumentPayload(
            new DocumentName("notes.txt"),
            DocumentContentType.PlainText,
            "text"u8.ToArray()));
        var declaredTooLarge = encoded.ToArray();
        var contentLengthOffset = FindContentLengthOffset(declaredTooLarge);
        BinaryPrimitives.WriteUInt64BigEndian(declaredTooLarge.AsSpan(contentLengthOffset, 8), 5);

        Assert.AreEqual(InnerDocumentPayloadStatus.TrailingOrTruncatedData, codec.Read(declaredTooLarge).Status);
        Assert.AreEqual(
            InnerDocumentPayloadStatus.TrailingOrTruncatedData,
            codec.Read([.. encoded, 0x00]).Status);
    }

    [TestMethod]
    public void Read_InvalidUtf8Content_IsRejected()
    {
        var codec = new InnerDocumentPayloadCodec();
        var encoded = codec.Write(new InnerDocumentPayload(
            new DocumentName("notes.txt"),
            DocumentContentType.PlainText,
            "text"u8.ToArray()));
        encoded[^1] = 0xFF;

        Assert.AreEqual(InnerDocumentPayloadStatus.InvalidUtf8, codec.Read(encoded).Status);
    }

    [TestMethod]
    public void Read_PathDocumentNameFromUntrustedPayload_IsRejected()
    {
        var codec = new InnerDocumentPayloadCodec();
        var encoded = codec.Write(new InnerDocumentPayload(
            new DocumentName("notes.txt"),
            DocumentContentType.PlainText,
            "text"u8.ToArray()));
        var nameOffset = 15;
        encoded[nameOffset] = (byte)'/';

        Assert.AreEqual(InnerDocumentPayloadStatus.InvalidDocumentName, codec.Read(encoded).Status);
    }

    private static int FindContentLengthOffset(byte[] encoded)
    {
        var nameLength = BinaryPrimitives.ReadUInt16BigEndian(encoded.AsSpan(13, 2));
        var contentTypeLengthOffset = 15 + nameLength;
        var contentTypeLength = BinaryPrimitives.ReadUInt16BigEndian(encoded.AsSpan(contentTypeLengthOffset, 2));
        return contentTypeLengthOffset + 2 + contentTypeLength;
    }
}
