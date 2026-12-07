using System.IO;
using Aegis.Application.Abstractions.Documents;
using Aegis.Domain.Documents;
using Aegis.Infrastructure.Documents;
using UglyToad.PdfPig.Core;
using UglyToad.PdfPig.Fonts.Standard14Fonts;
using UglyToad.PdfPig.Writer;

namespace Aegis.Tests.Infrastructure.Documents;

[TestClass]
public sealed class WindowsPdfPagePreviewServiceTests
{
    [TestMethod]
    public async Task RendersOriginalPagesIncludingPageWithoutTextAndClearsImages()
    {
        var builder = new PdfDocumentBuilder();
        var font = builder.AddStandard14Font(Standard14Font.Helvetica);
        builder.AddPage(600,800).AddText("Actual PDF layout",24,new PdfPoint(60,700),font);
        builder.AddPage(400,400); // No text layer must still produce a visible page.
        await using var session = new DocumentPreviewSession(new DocumentId("pdf"),DocumentContentType.Pdf,
            new MemoryStream(builder.Build()),new DocumentAccessPolicy());
        var result = await new WindowsPdfPagePreviewService().RenderPdfAsync(session);
        Assert.HasCount(2,result.Pages);
        foreach (var bytes in result.Pages)
            CollectionAssert.AreEqual(new byte[] {137,80,78,71,13,10,26,10},bytes.Take(8).ToArray());
        result.Dispose();
        Assert.IsTrue(result.Pages.All(p=>p.All(b=>b==0)));
    }

    [TestMethod]
    public async Task RejectsExcessPagesBeforeRendering()
    {
        var builder = new PdfDocumentBuilder();
        for (var i=0;i<=WindowsPdfPagePreviewService.MaximumPages;i++) builder.AddPage(100,100);
        await using var session = new DocumentPreviewSession(new DocumentId("pdf"),DocumentContentType.Pdf,
            new MemoryStream(builder.Build()),new DocumentAccessPolicy());
        await Assert.ThrowsAsync<InvalidDataException>(()=>new WindowsPdfPagePreviewService().RenderPdfAsync(session));
    }

    [TestMethod]
    public async Task RejectsOtherFormatsInsteadOfPassingThemToPdfEngine()
    {
        await using var session = new DocumentPreviewSession(new DocumentId("txt"),DocumentContentType.PlainText,
            new MemoryStream(new byte[]{1,2,3}),new DocumentAccessPolicy());
        await Assert.ThrowsAsync<InvalidDataException>(()=>new WindowsPdfPagePreviewService().RenderPdfAsync(session));
    }
}
