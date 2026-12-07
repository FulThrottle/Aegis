using Aegis.Application.Abstractions.Documents;

namespace Aegis.Application.Abstractions.Messaging;

public interface IReceivedAttachmentService
{
    Task<OpenSecureDocumentResult> OpenAsync(
        OpenReceivedAttachmentRequest request,
        CancellationToken cancellationToken = default);
}
