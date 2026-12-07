namespace Aegis.Application.Abstractions.Messaging;

public sealed record AttachmentPreparationResult(
    AttachmentPreparationStatus Status,
    PreparedAttachment? Attachment = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == AttachmentPreparationStatus.Succeeded;

    public static AttachmentPreparationResult Success(PreparedAttachment attachment) =>
        new(AttachmentPreparationStatus.Succeeded, attachment);

    public static AttachmentPreparationResult Failure(AttachmentPreparationStatus status, string? reason) =>
        new(status, FailureReason: reason);
}
