using Aegis.Domain.Messaging;

namespace Aegis.Application.Abstractions.Messaging;

public interface ILocalRecipientProfileProvider
{
    Task<LocalRecipientProfileResult> GetAsync(CancellationToken cancellationToken = default);
    Task<LocalRecipientProfileResult> ConfigureAsync(
        RecipientId recipientId,
        RecipientKeyId recipientKeyId,
        CancellationToken cancellationToken = default);
}
