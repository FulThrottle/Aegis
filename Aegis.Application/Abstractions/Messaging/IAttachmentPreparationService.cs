namespace Aegis.Application.Abstractions.Messaging;

public interface IAttachmentPreparationService
{
    Task<AttachmentPreparationResult> PrepareAsync(
        AttachmentPreparationRequest request,
        CancellationToken cancellationToken = default);
}
