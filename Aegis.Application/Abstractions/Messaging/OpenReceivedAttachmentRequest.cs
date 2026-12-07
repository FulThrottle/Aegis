using Aegis.Domain.Messaging;

namespace Aegis.Application.Abstractions.Messaging;

public sealed class OpenReceivedAttachmentRequest
{
    private readonly byte[] _content;

    public OpenReceivedAttachmentRequest(byte[] content, RecipientId localRecipientId, RecipientKeyId localRecipientKeyId)
    {
        ArgumentNullException.ThrowIfNull(content);
        _content = content.ToArray();
        LocalRecipientId = localRecipientId;
        LocalRecipientKeyId = localRecipientKeyId;
    }

    public byte[] Content => _content.ToArray();
    public RecipientId LocalRecipientId { get; }
    public RecipientKeyId LocalRecipientKeyId { get; }
}
