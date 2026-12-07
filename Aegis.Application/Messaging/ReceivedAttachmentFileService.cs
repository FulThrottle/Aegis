using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Abstractions.Messaging;

namespace Aegis.Application.Messaging;

public sealed class ReceivedAttachmentFileService : IReceivedAttachmentFileService
{
    private readonly IAttachmentContentReader _contentReader;
    private readonly ILocalRecipientProfileProvider _profileProvider;
    private readonly IReceivedAttachmentService _receivedAttachmentService;

    public ReceivedAttachmentFileService(
        IAttachmentContentReader contentReader,
        ILocalRecipientProfileProvider profileProvider,
        IReceivedAttachmentService receivedAttachmentService)
    {
        _contentReader = contentReader;
        _profileProvider = profileProvider;
        _receivedAttachmentService = receivedAttachmentService;
    }

    public async Task<OpenSecureDocumentResult> OpenAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var profile = await _profileProvider.GetAsync(cancellationToken);
        if (!profile.Succeeded || profile.Profile is null)
            return OpenSecureDocumentResult.AccessDenied(profile.FailureReason ?? "Local recipient profile is not configured.");

        var content = await _contentReader.ReadAsync(path, cancellationToken);
        if (!content.Succeeded || content.Content is null)
            return OpenSecureDocumentResult.InvalidPayload(content.FailureReason ?? "Protected attachment could not be read.");

        return await _receivedAttachmentService.OpenAsync(
            new OpenReceivedAttachmentRequest(content.Content, profile.Profile.RecipientId, profile.Profile.RecipientKeyId),
            cancellationToken);
    }
}
