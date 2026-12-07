using Aegis.Application.Abstractions.Documents;

namespace Aegis.Application.Abstractions.Messaging;

public interface IReceivedAttachmentFileService
{
    Task<OpenSecureDocumentResult> OpenAsync(string path, CancellationToken cancellationToken = default);
}
