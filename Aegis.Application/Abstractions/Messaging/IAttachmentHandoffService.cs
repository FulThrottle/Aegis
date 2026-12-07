namespace Aegis.Application.Abstractions.Messaging;

public interface IAttachmentHandoffService
{
    Task<AttachmentHandoffResult> StageAsync(
        PreparedAttachment attachment,
        string destinationPath,
        CancellationToken cancellationToken = default);
}
