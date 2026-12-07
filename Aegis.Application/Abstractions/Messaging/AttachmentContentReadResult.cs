namespace Aegis.Application.Abstractions.Messaging;

public sealed record AttachmentContentReadResult(byte[]? Content, string? FailureReason = null)
{
    public bool Succeeded => Content is not null;
}
