using Aegis.Domain.Documents;
using Aegis.Infrastructure.Documents;

namespace Aegis.Tests.Infrastructure.Documents;

[TestClass]
public sealed class BasicDocumentFormatDetectorTests
{
    [TestMethod]
    public void DetectFromPath_DetectsSupportedExtensions()
    {
        var detector = new BasicDocumentFormatDetector();

        Assert.AreEqual(DocumentContentType.Pdf, detector.DetectFromPath("report.pdf"));
        Assert.AreEqual(DocumentContentType.PlainText, detector.DetectFromPath("notes.txt"));
        Assert.AreEqual(DocumentContentType.Docx, detector.DetectFromPath("brief.docx"));
        Assert.AreEqual(DocumentContentType.Xlsx, detector.DetectFromPath("sheet.xlsx"));
    }

    [TestMethod]
    public void DetectFromPath_ReturnsUnknownForUnknownExtension()
    {
        var detector = new BasicDocumentFormatDetector();

        Assert.AreEqual(DocumentContentType.Unknown, detector.DetectFromPath("archive.zip"));
    }
}
