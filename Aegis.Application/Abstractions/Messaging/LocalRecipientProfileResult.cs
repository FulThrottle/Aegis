namespace Aegis.Application.Abstractions.Messaging;

public sealed record LocalRecipientProfileResult(
    LocalRecipientProfileStatus Status,
    LocalRecipientProfile? Profile = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == LocalRecipientProfileStatus.Succeeded;
}
