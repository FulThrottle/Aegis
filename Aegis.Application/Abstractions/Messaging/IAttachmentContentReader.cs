namespace Aegis.Application.Abstractions.Messaging;

public interface IAttachmentContentReader
{
    Task<AttachmentContentReadResult> ReadAsync(string path, CancellationToken cancellationToken = default);
}
