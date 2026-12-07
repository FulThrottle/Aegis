namespace Aegis.Application.Abstractions.Messaging;

public interface IOutboundAttachmentService
{
    Task<AttachmentHandoffResult> PrepareAndStageAsync(
        MultiRecipientAttachmentPreparationRequest request,
        string destinationPath,
        CancellationToken cancellationToken = default);
}
