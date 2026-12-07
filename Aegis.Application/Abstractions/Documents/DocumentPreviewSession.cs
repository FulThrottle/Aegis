using Aegis.Domain.Documents;

namespace Aegis.Application.Abstractions.Documents;

public sealed record DocumentPreviewSession(
    DocumentId DocumentId,
    DocumentContentType ContentType,
    Stream ContentStream,
    DocumentAccessPolicy AccessPolicy) : IAsyncDisposable
{
    public ValueTask DisposeAsync() => ContentStream.DisposeAsync();
}
