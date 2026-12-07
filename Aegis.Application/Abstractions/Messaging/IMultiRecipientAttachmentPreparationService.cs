namespace Aegis.Application.Abstractions.Messaging;

public interface IMultiRecipientAttachmentPreparationService
{
    Task<AttachmentPreparationResult> PrepareAsync(
        MultiRecipientAttachmentPreparationRequest request,
        CancellationToken cancellationToken = default);
}
