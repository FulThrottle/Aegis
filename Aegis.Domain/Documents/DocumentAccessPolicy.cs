namespace Aegis.Domain.Documents;

public sealed record DocumentAccessPolicy
{
    public DocumentAccessPolicy(
        bool oneOpen = false,
        TimeSpan? timeToLive = null,
        DateTimeOffset? expiresAt = null,
        bool allowExport = false,
        bool allowExternalOpen = false,
        bool localOnly = true)
    {
        if (timeToLive <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(timeToLive), timeToLive, "Time to live must be positive.");
        }

        OneOpen = oneOpen;
        TimeToLive = timeToLive;
        ExpiresAt = expiresAt;
        AllowExport = allowExport;
        AllowExternalOpen = allowExternalOpen;
        LocalOnly = localOnly;
    }

    public bool OneOpen { get; }

    public TimeSpan? TimeToLive { get; }

    public DateTimeOffset? ExpiresAt { get; }

    public bool AllowExport { get; }

    public bool AllowExternalOpen { get; }

    public bool LocalOnly { get; }

    public bool IsExpired(DateTimeOffset now) => ExpiresAt is { } expiresAt && now >= expiresAt;
}
