namespace Aegis.Application.Abstractions.Messaging;

public sealed class PreparedAttachment
{
    private readonly byte[] _content;

    public PreparedAttachment(string fileName, string contentType, byte[] content)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        ArgumentException.ThrowIfNullOrWhiteSpace(contentType);
        ArgumentNullException.ThrowIfNull(content);
        FileName = fileName;
        ContentType = contentType;
        _content = content.ToArray();
    }

    public string FileName { get; }
    public string ContentType { get; }
    public byte[] Content => _content.ToArray();
}
