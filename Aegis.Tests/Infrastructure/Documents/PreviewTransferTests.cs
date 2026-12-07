using System.Text;
using Aegis.Application.Abstractions.Documents;

namespace Aegis.Tests.Infrastructure.Documents;

[TestClass]
public sealed class PreviewTransferTests
{
    [TestMethod]
    public async Task Text_RoundTripsAndErasesSenderAndReceiverStorage()
    {
        using var text = new DocumentTextBuffer(); text.Append("Україна 😀\r\n");
        var original = text.Memory;
        using var pipe = new MemoryStream();
        await PreviewTransfer.WriteAsync(pipe,"sample.txt",text,null,default);
        Assert.AreEqual(-1, original.Span.IndexOfAnyExcept('\0'));
        pipe.Position=0;
        using var packet=await PreviewTransfer.ReadAsync(pipe,default);
        Assert.AreEqual("sample.txt",packet.Name);
        Assert.AreEqual("Україна 😀\r\n",packet.Text!.Memory.Span.ToString());
        var received=packet.Text.Memory; packet.Dispose();
        Assert.AreEqual(-1,received.Span.IndexOfAnyExcept('\0'));
    }

    [TestMethod]
    public async Task Pages_RoundTripAndDisposeZerosImages()
    {
        using var pages=new DocumentPagePreview(new[] { new byte[] { 1,2,3 }, new byte[] { 4,5 } });
        using var stream=new MemoryStream();
        await PreviewTransfer.WriteAsync(stream,"pages.pdf",null,pages,default); stream.Position=0;
        using var packet=await PreviewTransfer.ReadAsync(stream,default);
        Assert.HasCount(2,packet.Pages!.Pages);
        CollectionAssert.AreEqual(pages.Pages[0],packet.Pages.Pages[0]);
        var bytes=packet.Pages.Pages[0];packet.Dispose();
        CollectionAssert.AreEqual(new byte[3],bytes);
    }

    [TestMethod]
    public async Task OversizeField_IsRejectedBeforeAllocation()
    {
        using var stream=new MemoryStream();
        using (var writer=new BinaryWriter(stream,Encoding.UTF8,true)) { writer.Write(1); writer.Write(int.MaxValue); }
        stream.Position=0;
        await Assert.ThrowsAsync<InvalidDataException>(async()=>await PreviewTransfer.ReadAsync(stream,default));
    }

    [TestMethod]
    public async Task TruncatedContent_IsRejected()
    {
        using var stream=new MemoryStream();
        using(var writer=new BinaryWriter(stream,Encoding.UTF8,true))
        { writer.Write(1); writer.Write(0); writer.Write(1); writer.Write(100); writer.Write((byte)65); }
        stream.Position=0;
        await Assert.ThrowsAsync<EndOfStreamException>(async()=>await PreviewTransfer.ReadAsync(stream,default));
    }

    [TestMethod]
    public async Task InvalidUtf8_IsRejected()
    {
        using var stream=new MemoryStream();
        using(var writer=new BinaryWriter(stream,Encoding.UTF8,true))
        { writer.Write(1); writer.Write(0); writer.Write(1); writer.Write(1); writer.Write((byte)0xff); }
        stream.Position=0;
        await Assert.ThrowsAsync<DecoderFallbackException>(async()=>await PreviewTransfer.ReadAsync(stream,default));
    }
}
