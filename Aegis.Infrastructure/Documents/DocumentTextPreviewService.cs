using System.Text;
using System.IO.Compression;
using Aegis.Application.Abstractions.Documents;
using Aegis.Domain.Documents;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;
using DocumentFormat.OpenXml.Wordprocessing;
using UglyToad.PdfPig;

namespace Aegis.Infrastructure.Documents;

public sealed class DocumentTextPreviewService : IDocumentTextPreviewService
{
    public const int MaximumCharacters = 2_000_000;
    public const int MaximumPdfPages = 500;
    public const int MaximumSpreadsheetCells = 100_000;

    public async Task<DocumentTextPreviewResult> CreateAsync(
        DocumentPreviewSession session,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        try
        {
            if (session.ContentStream.CanSeek) session.ContentStream.Position = 0;
            if (session.ContentType == DocumentContentType.PlainText)
            {
                return await DecodeTextAsync(session.ContentStream, cancellationToken);
            }

            if (session.ContentType == DocumentContentType.Docx || session.ContentType == DocumentContentType.Xlsx)
                ValidateOfficeArchive(session.ContentStream, cancellationToken);
            return session.ContentType == DocumentContentType.Pdf
                ? ExtractPdf(session.ContentStream, cancellationToken)
                : session.ContentType == DocumentContentType.Docx
                    ? ExtractDocx(session.ContentStream, cancellationToken)
                    : session.ContentType == DocumentContentType.Xlsx
                        ? ExtractXlsx(session.ContentStream, cancellationToken)
                        : new(false, FailureReason: "The document format is unsupported.");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception)
        {
            return new(false, FailureReason: "The protected document could not be rendered safely.");
        }
    }

    private static void ValidateOfficeArchive(Stream stream, CancellationToken cancellationToken)
    {
        if (!stream.CanSeek) throw new InvalidDataException("Office preview requires a bounded seekable stream.");
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true))
        {
            if (archive.Entries.Count > 10000) throw new InvalidDataException("Too many Office parts.");
            long total = 0;
            var buffer = new byte[8192];
            try
            {
                foreach (var entry in archive.Entries)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (entry.Length > 16 * 1024 * 1024 || (total += entry.Length) > 64 * 1024 * 1024)
                        throw new InvalidDataException("Office decompression budget exceeded.");
                    using var content = entry.Open();
                    long actual = 0;
                    int count;
                    while ((count = content.Read(buffer, 0, buffer.Length)) != 0)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        if ((actual += count) > entry.Length) throw new InvalidDataException("Invalid Office part size.");
                    }
                    if (actual != entry.Length) throw new InvalidDataException("Invalid Office part size.");
                }
            }
            finally { Array.Clear(buffer); }
        }
        stream.Position = 0;
    }

    private static DocumentTextPreviewResult ExtractPdf(Stream stream, CancellationToken cancellationToken)
    {
        using var document = PdfDocument.Open(stream);
        if (document.NumberOfPages > MaximumPdfPages)
            return new(false, FailureReason: "The PDF exceeds the safe page limit.");
        using var output = new PreviewBuilder();
        for (var page = 1; page <= document.NumberOfPages; page++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!Append(output, document.GetPage(page).Text))
                return new(false, FailureReason: "The PDF preview exceeds the safe character limit.");
        }
        if (output.IsWhiteSpace)
        {
            var notice = new DocumentTextBuffer();
            notice.Append("PDF не містить текстового шару для перегляду.");
            return new(true, notice);
        }
        return new(true, output.Detach());
    }

    private static DocumentTextPreviewResult ExtractDocx(Stream stream, CancellationToken cancellationToken)
    {
        using var document = WordprocessingDocument.Open(stream, false);
        var body = document.MainDocumentPart?.Document?.Body;
        if (body is null) return new(false, FailureReason: "The DOCX document body is missing.");
        using var output = new PreviewBuilder();
        foreach (var paragraph in body.Descendants<Paragraph>())
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!Append(output, paragraph.InnerText))
                return new(false, FailureReason: "The DOCX preview exceeds the safe character limit.");
        }
        return new(true, output.Detach());
    }

    private static DocumentTextPreviewResult ExtractXlsx(Stream stream, CancellationToken cancellationToken)
    {
        using var document = SpreadsheetDocument.Open(stream, false);
        var workbook = document.WorkbookPart;
        if (workbook is null) return new(false, FailureReason: "The XLSX workbook is missing.");
        var shared = workbook.SharedStringTablePart?.SharedStringTable;
        using var output = new PreviewBuilder();
        var cellCount = 0;
        foreach (var sheetPart in workbook.WorksheetParts)
        {
            var worksheet = sheetPart.Worksheet;
            if (worksheet is null) continue;
            foreach (var row in worksheet.Descendants<Row>())
            {
                cancellationToken.ThrowIfCancellationRequested();
                var firstCell = true;
                foreach (var cell in row.Elements<Cell>())
                {
                    if (++cellCount > MaximumSpreadsheetCells)
                        return new(false, FailureReason: "The XLSX preview exceeds the safe cell limit.");
                    if (!firstCell) output.Append("\t");
                    output.Append(ReadCell(cell, shared));
                    firstCell = false;
                }
                output.Append(Environment.NewLine);
            }
            output.Append(Environment.NewLine);
        }
        return new(true, output.Detach());
    }

    private static string ReadCell(Cell cell, SharedStringTable? shared)
    {
        var value = cell.CellValue?.InnerText ?? cell.InnerText;
        if (cell.DataType?.Value != CellValues.SharedString || shared is null ||
            !int.TryParse(value, out var index) || index < 0)
            return value;
        return shared.Elements<SharedStringItem>().ElementAtOrDefault(index)?.InnerText ?? string.Empty;
    }

    private static bool Append(PreviewBuilder output, string value)
    {
        if (output.Length + value.Length + Environment.NewLine.Length > MaximumCharacters) return false;
        output.Append(value);
        output.Append(Environment.NewLine);
        return true;
    }
    private sealed class PreviewBuilder : IDisposable
    {
        private DocumentTextBuffer? _text = new();
        public int Length => _text!.Length;
        public bool IsWhiteSpace => _text!.Memory.Span.IsWhiteSpace();
        public void Append(string value) => _text!.Append(value.AsSpan());
        public DocumentTextBuffer Detach() { var text = _text!; _text = null; return text; }
        public void Dispose() => _text?.Dispose();
    }

    private static async Task<DocumentTextPreviewResult> DecodeTextAsync(Stream stream, CancellationToken cancellationToken)
    {
        var bytes = new byte[4096];
        var chars = new char[4097];
        var text = new DocumentTextBuffer();
        var decoder = new UTF8Encoding(false, true).GetDecoder();
        var firstCharacter = true;
        try
        {
            while (true)
            {
                var count = await stream.ReadAsync(bytes.AsMemory(), cancellationToken);
                cancellationToken.ThrowIfCancellationRequested();
                var written = decoder.GetChars(bytes, 0, count, chars, 0, flush: count == 0);
                var start = firstCharacter && written > 0 && chars[0] == '\uFEFF' ? 1 : 0;
                if (written > 0) firstCharacter = false;
                text.Append(chars.AsSpan(start, written - start));
                Array.Clear(bytes);
                Array.Clear(chars);
                if (count == 0) break;
            }
            return new(true, text);
        }
        catch { text.Dispose(); throw; }
        finally { Array.Clear(bytes); Array.Clear(chars); decoder.Reset(); }
    }

}
