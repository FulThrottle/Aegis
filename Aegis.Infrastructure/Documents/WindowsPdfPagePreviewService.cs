using System.IO;
using Aegis.Application.Abstractions.Documents;
using Aegis.Domain.Documents;
using Windows.Data.Pdf;
using Windows.Storage.Streams;

namespace Aegis.Infrastructure.Documents;

public sealed class WindowsPdfPagePreviewService : IDocumentPagePreviewService
{
    public const int MaximumPages = 500;
    public const long MaximumRenderedBytes = 128L * 1024 * 1024;
    public const long MaximumPixels = 120_000_000;

    public async Task<DocumentPagePreview> RenderPdfAsync(DocumentPreviewSession session, CancellationToken cancellationToken = default)
    {
        if (session.ContentType != DocumentContentType.Pdf || !session.ContentStream.CanSeek)
            throw new InvalidDataException("A seekable PDF stream is required.");
        session.ContentStream.Position = 0;
        using var source = session.ContentStream.AsRandomAccessStream();
        var pdf = await PdfDocument.LoadFromStreamAsync(source).AsTask(cancellationToken);
        if (pdf.PageCount == 0 || pdf.PageCount > MaximumPages) throw new InvalidDataException("PDF page limit exceeded.");
        var pages = new List<byte[]>();
        long total = 0, pixels = 0;
        try
        {
            for (uint index = 0; index < pdf.PageCount; index++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var page = pdf.GetPage(index);
                var size = page.Size;
                if (!double.IsFinite(size.Width) || !double.IsFinite(size.Height) || size.Width <= 0 || size.Height <= 0)
                    throw new InvalidDataException("Invalid PDF page geometry.");
                const uint width = 1400;
                var heightValue = Math.Ceiling(width * size.Height / size.Width);
                if (heightValue < 1 || heightValue > 10000) throw new InvalidDataException("PDF page dimensions exceeded.");
                var height = (uint)heightValue;
                pixels += (long)width * height;
                if (pixels > MaximumPixels) throw new InvalidDataException("PDF rendering budget exceeded.");
                using var output = new InMemoryRandomAccessStream();
                await page.RenderToStreamAsync(output, new PdfPageRenderOptions { DestinationWidth = width, DestinationHeight = height }).AsTask(cancellationToken);
                if (output.Size > 16 * 1024 * 1024 || total + (long)output.Size > MaximumRenderedBytes)
                    throw new InvalidDataException("PDF image budget exceeded.");
                var bytes = new byte[(int)output.Size];
                pages.Add(bytes); total += bytes.Length;
                output.Seek(0);
                using var reader = new DataReader(output);
                if (await reader.LoadAsync((uint)bytes.Length).AsTask(cancellationToken) != bytes.Length)
                    throw new InvalidDataException("Incomplete PDF image.");
                reader.ReadBytes(bytes);
            }
            return new DocumentPagePreview(pages);
        }
        catch { foreach (var bytes in pages) Array.Clear(bytes); throw; }
    }
}
