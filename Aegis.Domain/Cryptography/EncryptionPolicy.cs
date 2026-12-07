namespace Aegis.Domain.Cryptography;

public sealed record EncryptionPolicy
{
    public EncryptionPolicy(
        EncryptedPayloadVersion payloadVersion,
        AlgorithmName algorithmName,
        KeyScope keyScope,
        TimeSpan? timeToLive = null,
        bool allowSingleOpenOnly = false)
    {
        if (timeToLive <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(timeToLive), timeToLive, "Time to live must be positive.");
        }

        PayloadVersion = payloadVersion;
        AlgorithmName = algorithmName;
        KeyScope = keyScope;
        TimeToLive = timeToLive;
        AllowSingleOpenOnly = allowSingleOpenOnly;
    }

    public EncryptedPayloadVersion PayloadVersion { get; }

    public AlgorithmName AlgorithmName { get; }

    public KeyScope KeyScope { get; }

    public TimeSpan? TimeToLive { get; }

    public bool AllowSingleOpenOnly { get; }
}
