namespace Aegis.Application.Abstractions.Cryptography;

public interface IRecipientKeyEnvelopeService
{
    Task<RecipientKeyEnvelopeResult> WrapAsync(
        WrapKeyForRecipientRequest request,
        CancellationToken cancellationToken = default);

    Task<RecipientKeyEnvelopeResult> UnwrapAsync(
        UnwrapRecipientKeyRequest request,
        CancellationToken cancellationToken = default);
}
