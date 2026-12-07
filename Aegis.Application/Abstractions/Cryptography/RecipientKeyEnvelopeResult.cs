namespace Aegis.Application.Abstractions.Cryptography;

public sealed class RecipientKeyEnvelopeResult
{
    private readonly byte[]? _unwrappedKeyMaterial;

    private RecipientKeyEnvelopeResult(
        RecipientKeyEnvelopeStatus status,
        RecipientKeyEnvelope? envelope,
        byte[]? unwrappedKeyMaterial,
        string? failureReason)
    {
        Status = status;
        Envelope = envelope;
        _unwrappedKeyMaterial = unwrappedKeyMaterial?.ToArray();
        FailureReason = failureReason;
    }

    public RecipientKeyEnvelopeStatus Status { get; }
    public RecipientKeyEnvelope? Envelope { get; }
    public byte[]? UnwrappedKeyMaterial => _unwrappedKeyMaterial?.ToArray();
    public string? FailureReason { get; }
    public bool Succeeded => Status == RecipientKeyEnvelopeStatus.Succeeded;

    public static RecipientKeyEnvelopeResult Wrapped(RecipientKeyEnvelope envelope) =>
        new(RecipientKeyEnvelopeStatus.Succeeded, envelope, null, null);

    public static RecipientKeyEnvelopeResult Unwrapped(byte[] keyMaterial) =>
        new(RecipientKeyEnvelopeStatus.Succeeded, null, keyMaterial, null);

    public static RecipientKeyEnvelopeResult Failure(RecipientKeyEnvelopeStatus status, string? reason = null)
    {
        if (status == RecipientKeyEnvelopeStatus.Succeeded)
            throw new ArgumentException("Failure status cannot be Succeeded.", nameof(status));
        return new(status, null, null, reason);
    }
}
