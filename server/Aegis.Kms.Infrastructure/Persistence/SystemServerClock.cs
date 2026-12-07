using Aegis.Kms.Application.Policies;

namespace Aegis.Kms.Infrastructure.Persistence;

public sealed class SystemServerClock : IServerClock
{
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}
