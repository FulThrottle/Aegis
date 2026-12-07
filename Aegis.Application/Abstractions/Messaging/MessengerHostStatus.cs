using Aegis.Domain.Messaging;

namespace Aegis.Application.Abstractions.Messaging;

public sealed record MessengerHostStatus(
    MessengerAvailabilityState AvailabilityState,
    string? Message = null);
