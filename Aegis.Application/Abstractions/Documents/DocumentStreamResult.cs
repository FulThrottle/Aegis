using Aegis.Domain.Documents;

namespace Aegis.Application.Abstractions.Documents;

public sealed record DocumentStreamResult(
    DocumentStreamStatus Status,
    Stream? ContentStream = null,
    DocumentName? Name = null,
    DocumentContentType? ContentType = null,
    long? SizeInBytes = null,
    string? FailureReason = null)
{
    public bool Succeeded => Status == DocumentStreamStatus.Succeeded;

    public static DocumentStreamResult Success(
        Stream contentStream,
        DocumentName name,
        DocumentContentType contentType,
        long sizeInBytes) =>
        new(DocumentStreamStatus.Succeeded, contentStream, name, contentType, sizeInBytes);

    public static DocumentStreamResult SourceNotFound(string? failureReason = null) =>
        new(DocumentStreamStatus.SourceNotFound, FailureReason: failureReason);

    public static DocumentStreamResult Unsupported(string? failureReason = null) =>
        new(DocumentStreamStatus.UnsupportedFormat, FailureReason: failureReason);
}
