using Aegis.Application.Abstractions.Messaging;

namespace Aegis.Infrastructure.Messaging;

public sealed class FileAttachmentContentReader : IAttachmentContentReader
{
    public const int MaximumAttachmentSize = 32 * 1024 * 1024;

    public async Task<AttachmentContentReadResult> ReadAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!string.Equals(Path.GetExtension(path), ".aegis", StringComparison.OrdinalIgnoreCase))
            return new(null, "Only .aegis protected attachments are supported.");
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) return new(null, "Protected attachment was not found.");
            if (info.Length is <= 0 or > MaximumAttachmentSize) return new(null, "Protected attachment size is invalid.");
            var content = await File.ReadAllBytesAsync(path, cancellationToken);
            return new(content);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        { return new(null, "Protected attachment could not be read."); }
    }
}
