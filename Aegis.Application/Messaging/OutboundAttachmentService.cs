using Aegis.Application.Abstractions.Messaging;

namespace Aegis.Application.Messaging;

public sealed class OutboundAttachmentService : IOutboundAttachmentService
{
    private readonly IMultiRecipientAttachmentPreparationService _preparationService;
    private readonly IAttachmentHandoffService _handoffService;

    public OutboundAttachmentService(
        IMultiRecipientAttachmentPreparationService preparationService,
        IAttachmentHandoffService handoffService)
    {
        _preparationService = preparationService;
        _handoffService = handoffService;
    }

    public async Task<AttachmentHandoffResult> PrepareAndStageAsync(
        MultiRecipientAttachmentPreparationRequest request,
        string destinationPath,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);
        var prepared = await _preparationService.PrepareAsync(request, cancellationToken);
        if (!prepared.Succeeded || prepared.Attachment is null)
            return new(false, FailureReason: prepared.FailureReason ?? "Protected attachment preparation failed.");
        return await _handoffService.StageAsync(prepared.Attachment, destinationPath, cancellationToken);
    }
}
