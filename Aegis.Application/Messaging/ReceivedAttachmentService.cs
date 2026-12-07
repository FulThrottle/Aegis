using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Abstractions.Messaging;
using Aegis.Domain.Documents;

namespace Aegis.Application.Messaging;

public sealed class ReceivedAttachmentService : IReceivedAttachmentService
{
    private readonly IAttachmentEnvelopeCodec _codec;
    private readonly IProtectedActionGate _protectedActionGate;
    private readonly IRecipientKeyEnvelopeService _recipientKeyEnvelopeService;
    private readonly ICryptographyService _cryptographyService;
    private readonly HashSet<DocumentId> _openedOneTimeDocuments = [];
    private readonly SemaphoreSlim _oneOpenLock = new(1, 1);

    public ReceivedAttachmentService(
        IAttachmentEnvelopeCodec codec,
        IProtectedActionGate protectedActionGate,
        IRecipientKeyEnvelopeService recipientKeyEnvelopeService,
        ICryptographyService cryptographyService)
    {
        _codec = codec;
        _protectedActionGate = protectedActionGate;
        _recipientKeyEnvelopeService = recipientKeyEnvelopeService;
        _cryptographyService = cryptographyService;
    }

    public async Task<OpenSecureDocumentResult> OpenAsync(
        OpenReceivedAttachmentRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var decoded = _codec.Decode(request.Content);
        if (!decoded.Succeeded || decoded.Descriptor is null || decoded.EncryptedPayload is null)
            return OpenSecureDocumentResult.InvalidPayload(decoded.FailureReason ?? "Attachment envelope is invalid.");

        var matches = decoded.RecipientKeyEnvelopes?
            .Where(x => x.RecipientId == request.LocalRecipientId && x.RecipientKeyId == request.LocalRecipientKeyId)
            .ToArray() ?? [];
        if (matches.Length != 1)
            return OpenSecureDocumentResult.AccessDenied("Exactly one recipient key envelope must match the local identity and certificate.");

        var gate = await _protectedActionGate.AuthenticateForProtectedActionAsync(
            new ProtectedActionRequest("Authenticate before opening a received protected attachment."), cancellationToken);
        if (!gate.Succeeded)
            return OpenSecureDocumentResult.AccessDenied(gate.FailureReason ?? "Protected attachment access was denied.");

        await _oneOpenLock.WaitAsync(cancellationToken);
        try
        {
            var descriptor = decoded.Descriptor;
            if (descriptor.AccessPolicy.IsExpired(DateTimeOffset.UtcNow))
                return OpenSecureDocumentResult.Expired("Protected attachment access policy has expired.");
            if (descriptor.AccessPolicy.OneOpen && _openedOneTimeDocuments.Contains(descriptor.Metadata.Id))
                return OpenSecureDocumentResult.OneOpenAlreadyUsed("This attachment has already used its one permitted preview.");
            if (descriptor.Metadata.ContentType != DocumentContentType.PlainText)
                return OpenSecureDocumentResult.UnsupportedFormat("Only text/plain received attachments are supported.");

            var unwrapped = await _recipientKeyEnvelopeService.UnwrapAsync(
                new UnwrapRecipientKeyRequest(request.LocalRecipientId, matches[0]), cancellationToken);
            if (!unwrapped.Succeeded || unwrapped.UnwrappedKeyMaterial is null)
                return OpenSecureDocumentResult.AccessDenied(unwrapped.FailureReason ?? "Recipient document key could not be unwrapped.");

            var payload = decoded.EncryptedPayload;
            var keyMaterial = unwrapped.UnwrappedKeyMaterial;
            DecryptionResult decrypted;
            try
            {
                decrypted = await _cryptographyService.DecryptAsync(
                    new DecryptionRequest(payload.Ciphertext, payload.Nonce, payload.AuthenticationTag,
                        keyMaterial, payload.KeyId, payload.PayloadVersion, payload.AlgorithmName), cancellationToken);
            }
            finally { Array.Clear(keyMaterial); }
            if (!decrypted.Succeeded || decrypted.Plaintext is null)
                return OpenSecureDocumentResult.InvalidPayload(decrypted.FailureReason ?? "Attachment decryption failed.");

            var session = new DocumentPreviewSession(descriptor.Metadata.Id, descriptor.Metadata.ContentType,
                new MemoryStream(decrypted.Plaintext, writable: false), descriptor.AccessPolicy);
            if (descriptor.AccessPolicy.OneOpen) _openedOneTimeDocuments.Add(descriptor.Metadata.Id);
            return OpenSecureDocumentResult.Success(session);
        }
        finally { _oneOpenLock.Release(); }
    }
}
