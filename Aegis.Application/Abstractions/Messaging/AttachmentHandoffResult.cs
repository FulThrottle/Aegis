namespace Aegis.Application.Abstractions.Messaging;

public sealed record AttachmentHandoffResult(bool Succeeded, string? StagedPath = null, string? FailureReason = null);
