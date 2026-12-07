using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.Documents;
using DocumentFormat.OpenXml.Packaging;
using UglyToad.PdfPig;

namespace Aegis.Infrastructure.SecureFiles;

public sealed class FileProtectedFileContentSource : IProtectedFileContentSource
{
    public async Task<ProtectedDocumentSource?> OpenDocumentAsync(
        string path,
        CancellationToken cancellationToken = default)
    {
        var contentType = FromExtension(Path.GetExtension(path));
        if (contentType == DocumentContentType.Unknown) return null;

        FileStream? stream = null;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length is <= 0 or > SecurePackageV3Codec.MaximumCiphertextLength)
                return null;

            stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            if (!await HasExpectedStructureAsync(stream, contentType, cancellationToken))
            {
                await stream.DisposeAsync();
                return null;
            }

            stream.Position = 0;
            return new(stream, new DocumentName(Path.GetFileName(path)), contentType);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (stream is not null) await stream.DisposeAsync();
            throw;
        }
        catch (Exception)
        {
            if (stream is not null) await stream.DisposeAsync();
            return null;
        }
    }

    public async Task<ProtectedPackage?> ReadPackageAsync(string path, CancellationToken cancellationToken = default)
    {
        if (!string.Equals(Path.GetExtension(path), ".aegis", StringComparison.OrdinalIgnoreCase)) return null;
        try
        {
            var info = new FileInfo(path);
            return info.Exists && info.Length is > 0 and <= SecurePackageV3Codec.MaximumPackageLength
                ? new ProtectedPackage(await File.ReadAllBytesAsync(path, cancellationToken)) : null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) { return null; }
    }

    private static DocumentContentType FromExtension(string extension) => extension.ToLowerInvariant() switch
    {
        ".txt" => DocumentContentType.PlainText,
        ".pdf" => DocumentContentType.Pdf,
        ".docx" => DocumentContentType.Docx,
        ".xlsx" => DocumentContentType.Xlsx,
        _ => DocumentContentType.Unknown
    };

    private static async Task<bool> HasExpectedStructureAsync(
        Stream stream,
        DocumentContentType contentType,
        CancellationToken cancellationToken)
    {
        if (contentType == DocumentContentType.PlainText) return true;
        if (contentType == DocumentContentType.Pdf)
        {
            var signature = new byte[5];
            var read = await stream.ReadAsync(signature, cancellationToken);
            if (read != signature.Length || !signature.AsSpan().SequenceEqual("%PDF-"u8)) return false;
            stream.Position = 0;
            using var pdf = PdfDocument.Open(stream);
            return pdf.NumberOfPages is > 0 and <= Aegis.Infrastructure.Documents.DocumentTextPreviewService.MaximumPdfPages;
        }

        stream.Position = 0;
        if (contentType == DocumentContentType.Docx)
        {
            using var document = WordprocessingDocument.Open(stream, false);
            return document.MainDocumentPart?.Document?.Body is not null;
        }

        using var workbook = SpreadsheetDocument.Open(stream, false);
        return workbook.WorkbookPart?.Workbook is not null;
    }
}
