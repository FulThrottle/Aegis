using Aegis.Domain.Messaging;

namespace Aegis.Application.Abstractions.Messaging;

public sealed record LocalRecipientProfile(RecipientId RecipientId, RecipientKeyId RecipientKeyId);
