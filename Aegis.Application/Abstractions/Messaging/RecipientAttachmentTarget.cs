using Aegis.Domain.Messaging;

namespace Aegis.Application.Abstractions.Messaging;

public sealed record RecipientAttachmentTarget(RecipientId RecipientId, RecipientKeyId RecipientKeyId);
