namespace Aegis.Kms.Application.Registrations;

public static class ProtectedDocumentContentTypePolicy
{
    private static readonly HashSet<string> Supported = new(StringComparer.Ordinal)
    {
        "text/plain",
        "application/pdf",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    };

    public static bool IsSupported(string? contentType) =>
        contentType is not null && Supported.Contains(contentType);
}
