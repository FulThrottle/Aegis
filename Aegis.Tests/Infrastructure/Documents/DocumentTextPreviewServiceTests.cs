using Aegis.Application.Abstractions.Documents;
using Aegis.Domain.Documents;
using Aegis.Infrastructure.Documents;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;
using DocumentFormat.OpenXml.Wordprocessing;
using UglyToad.PdfPig.Core;
using UglyToad.PdfPig.Fonts.Standard14Fonts;
using UglyToad.PdfPig.Writer;

namespace Aegis.Tests.Infrastructure.Documents;

[TestClass]
public sealed class DocumentTextPreviewServiceTests
{
    [TestMethod]
    public async Task CreateAsync_Pdf_ExtractsTextFromMemoryStream()
    {
        var builder = new PdfDocumentBuilder();
        var font = builder.AddStandard14Font(Standard14Font.Helvetica);
        var page = builder.AddPage(600, 800);
        page.AddText("Protected PDF text", 12, new PdfPoint(50, 700), font);
        var stream = new MemoryStream(builder.Build(), writable: false);
        await using var session = CreateSession(DocumentContentType.Pdf, stream);

        using var result = await new DocumentTextPreviewService().CreateAsync(session);

        Assert.IsTrue(result.Succeeded);
        StringAssert.Contains(result.Text!.Memory.Span.ToString(), "Protected PDF text");
    }

    [TestMethod]
    public async Task CreateAsync_Docx_ExtractsTextFromMemoryStream()
    {
        var stream = new MemoryStream();
        using (var document = WordprocessingDocument.Create(stream, WordprocessingDocumentType.Document, true))
        {
            var part = document.AddMainDocumentPart();
            part.Document = new Document(new Body(new Paragraph(
                new DocumentFormat.OpenXml.Wordprocessing.Run(
                    new DocumentFormat.OpenXml.Wordprocessing.Text("Protected Word text")))));
        }
        stream.Position = 0;
        await using var session = CreateSession(DocumentContentType.Docx, stream);

        using var result = await new DocumentTextPreviewService().CreateAsync(session);

        Assert.IsTrue(result.Succeeded);
        StringAssert.Contains(result.Text!.Memory.Span.ToString(), "Protected Word text");
    }

    [TestMethod]
    public async Task CreateAsync_Xlsx_ExtractsCellsFromMemoryStream()
    {
        var stream = new MemoryStream();
        using (var document = SpreadsheetDocument.Create(stream, SpreadsheetDocumentType.Workbook, true))
        {
            var workbookPart = document.AddWorkbookPart();
            workbookPart.Workbook = new Workbook();
            var worksheetPart = workbookPart.AddNewPart<WorksheetPart>();
            worksheetPart.Worksheet = new Worksheet(new SheetData(
                new Row(new Cell { DataType = CellValues.String, CellValue = new CellValue("Protected Excel value") })));
            var sheets = workbookPart.Workbook.AppendChild(new Sheets());
            sheets.Append(new Sheet { Id = workbookPart.GetIdOfPart(worksheetPart), SheetId = 1, Name = "Sheet1" });
        }
        stream.Position = 0;
        await using var session = CreateSession(DocumentContentType.Xlsx, stream);

        using var result = await new DocumentTextPreviewService().CreateAsync(session);

        Assert.IsTrue(result.Succeeded);
        StringAssert.Contains(result.Text!.Memory.Span.ToString(), "Protected Excel value");
    }

    private static DocumentPreviewSession CreateSession(DocumentContentType contentType, Stream stream) =>
        new(new DocumentId("document-1"), contentType, stream, new DocumentAccessPolicy());
}
