namespace Aegis.Application.Abstractions.SecureFiles;

public sealed class ProtectedPackage
{
    public const string V3ContentType = "application/vnd.aegis.secure-document+octet-stream;version=3";
    private readonly byte[] _content;

    public ProtectedPackage(byte[] content)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (content.Length == 0)
        {
            throw new ArgumentException("Protected package content cannot be empty.", nameof(content));
        }

        _content = content.ToArray();
    }

    public int Length => _content.Length;
    public byte[] Content => _content.ToArray();
}
