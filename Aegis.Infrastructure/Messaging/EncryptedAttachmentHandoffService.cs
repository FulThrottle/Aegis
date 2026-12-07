using Aegis.Application.Abstractions.Messaging;

namespace Aegis.Infrastructure.Messaging;

public sealed class EncryptedAttachmentHandoffService : IAttachmentHandoffService
{
    public async Task<AttachmentHandoffResult> StageAsync(
        PreparedAttachment attachment,
        string destinationPath,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(attachment);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);
        if (!string.Equals(attachment.ContentType, "application/vnd.aegis.secure-document+json", StringComparison.Ordinal) ||
            !string.Equals(Path.GetExtension(destinationPath), ".aegis", StringComparison.OrdinalIgnoreCase))
            return new(false, FailureReason: "Only prepared Aegis encrypted attachments may be staged.");
        try
        {
            var fullPath = Path.GetFullPath(destinationPath);
            Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
            await File.WriteAllBytesAsync(fullPath, attachment.Content, cancellationToken);
            return new(true, fullPath);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        { return new(false, FailureReason: "Encrypted attachment could not be staged for handoff."); }
    }
}
