using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;

namespace Aegis.Application.SecureFiles;

// The trusted Element build supplies its current account and sole chat peer.
// KMS remains authoritative; these checks never substitute for server authorization.
public sealed class ElementProtectedDocumentService(IProtectedFileWorkflow workflow, IKmsSessionManager session)
{
    public const int MaximumSourceBytes = 32 * 1024 * 1024 - 32768;

    public Task<PrepareProtectedDocumentResult> PrepareAsync(Stream content, string fileName,
        string sender, string recipient, int joinedMembers, int invitedMembers, bool encrypted,
        int ttlMinutes, bool oneOpen, OperationId operation, CancellationToken cancellationToken = default)
    {
        var type = Path.GetExtension(fileName).ToLowerInvariant() switch
        {
            ".txt" => DocumentContentType.PlainText, ".pdf" => DocumentContentType.Pdf,
            ".docx" => DocumentContentType.Docx, ".xlsx" => DocumentContentType.Xlsx,
            _ => DocumentContentType.Unknown
        };
        if (!session.HasActiveSession || !string.Equals(sender, session.AccountId, StringComparison.Ordinal) ||
            joinedMembers != 2 || invitedMembers != 0 || !encrypted ||
            string.IsNullOrWhiteSpace(recipient) || !recipient.StartsWith('@') || !recipient.Contains(':') ||
            recipient == sender || ttlMinutes is < 1 or > 1440 ||
            string.IsNullOrWhiteSpace(fileName) || fileName.Contains('/') || fileName.Contains('\\') ||
            type == DocumentContentType.Unknown || !content.CanRead || !content.CanSeek ||
            content.Length is <= 0 or > MaximumSourceBytes)
            return Task.FromResult(PrepareProtectedDocumentResult.Failure(PrepareProtectedDocumentStatus.InvalidSource,
                "Потрібні активний сеанс Aegis для цього облікового запису, зашифрований особистий чат і підтримуваний файл."));
        return workflow.SendStreamAsync(new(content, new DocumentName(fileName), type,
            new DocumentAccessPolicy(oneOpen: oneOpen, timeToLive: TimeSpan.FromMinutes(ttlMinutes)),
            recipient, operation), cancellationToken);
    }
}
