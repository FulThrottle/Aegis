using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Application.Abstractions.Documents;
using Aegis.Domain.Cryptography;
using Aegis.Domain.Documents;

namespace Aegis.Application.Documents;

public sealed class SecureDocumentService : ISecureDocumentService
{
    private readonly IProtectedActionGate _protectedActionGate;
    private readonly IDocumentContentReader? _contentReader;
    private readonly ICryptographyService? _cryptographyService;
    private readonly IKeyManagementService? _keyManagementService;
    private readonly HashSet<DocumentId> _openedOneTimeDocuments = [];
    private readonly SemaphoreSlim _oneOpenLock = new(1, 1);

    public SecureDocumentService(IProtectedActionGate protectedActionGate)
        : this(protectedActionGate, null, null, null)
    {
    }

    public SecureDocumentService(
        IProtectedActionGate protectedActionGate,
        IDocumentContentReader? contentReader,
        ICryptographyService? cryptographyService,
        IKeyManagementService? keyManagementService)
    {
        _protectedActionGate = protectedActionGate;
        _contentReader = contentReader;
        _cryptographyService = cryptographyService;
        _keyManagementService = keyManagementService;
    }

    public Task<OpenSecureDocumentResult> OpenAsync(
        OpenSecureDocumentRequest request,
        CancellationToken cancellationToken = default) =>
        OpenForViewingAsync(request, cancellationToken);

    public async Task<OpenSecureDocumentResult> OpenForViewingAsync(
        OpenSecureDocumentRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var gateResult = await _protectedActionGate.AuthenticateForProtectedActionAsync(
            new ProtectedActionRequest("Authenticate before opening a protected secure document."),
            cancellationToken);

        if (!gateResult.Succeeded)
        {
            return OpenSecureDocumentResult.AccessDenied(
                gateResult.FailureReason ?? "Protected document access was denied.");
        }

        if (_cryptographyService is null || _keyManagementService is null)
        {
            return OpenSecureDocumentResult.NotImplemented(
                "Secure document decrypt and viewer workflow is not implemented yet.");
        }

        await _oneOpenLock.WaitAsync(cancellationToken);
        try
        {
            if (request.AccessPolicy.IsExpired(DateTimeOffset.UtcNow))
            {
                return OpenSecureDocumentResult.Expired("Protected document access policy has expired.");
            }

            if (request.AccessPolicy.OneOpen && _openedOneTimeDocuments.Contains(request.DocumentId))
            {
                return OpenSecureDocumentResult.OneOpenAlreadyUsed(
                    "This protected document has already used its one permitted preview.");
            }

            if (request.Descriptor?.Metadata.ContentType != DocumentContentType.PlainText)
            {
                return OpenSecureDocumentResult.UnsupportedFormat("Only text/plain preview is supported in the first secure document workflow.");
            }

            if (request.EncryptedPayload is null || request.Descriptor.EncryptionPolicy is null)
            {
                return OpenSecureDocumentResult.InvalidPayload("Encrypted document payload and encryption policy are required.");
            }

            var keyResult = await _keyManagementService.GetActiveKeyAsync(
                request.Descriptor.EncryptionPolicy.KeyScope,
                cancellationToken);

            if (!keyResult.Succeeded || keyResult.KeyHandle is null)
            {
                return OpenSecureDocumentResult.InvalidPayload(
                    keyResult.FailureReason ?? "Active document key was not available.");
            }

            if (keyResult.KeyHandle.KeyId != request.EncryptedPayload.KeyId)
            {
                return OpenSecureDocumentResult.InvalidPayload("Encrypted document key is not the active key for this scope.");
            }

            var decryptionResult = await _cryptographyService.DecryptAsync(
                new DecryptionRequest(
                    request.EncryptedPayload.Ciphertext,
                    request.EncryptedPayload.Nonce,
                    request.EncryptedPayload.AuthenticationTag,
                    keyResult.KeyHandle.KeyMaterial,
                    request.EncryptedPayload.KeyId,
                    request.EncryptedPayload.PayloadVersion,
                    request.EncryptedPayload.AlgorithmName),
                cancellationToken);

            if (!decryptionResult.Succeeded || decryptionResult.Plaintext is null)
            {
                return OpenSecureDocumentResult.InvalidPayload(
                    decryptionResult.FailureReason ?? "Protected document payload could not be decrypted.");
            }

            var previewSession = new DocumentPreviewSession(
                request.DocumentId,
                request.Descriptor.Metadata.ContentType,
                new MemoryStream(decryptionResult.Plaintext, writable: false),
                request.AccessPolicy);

            if (request.AccessPolicy.OneOpen)
            {
                _openedOneTimeDocuments.Add(request.DocumentId);
            }

            return OpenSecureDocumentResult.Success(previewSession);
        }
        finally
        {
            _oneOpenLock.Release();
        }
    }

    public Task<PrepareDocumentResult> PrepareAsync(
        PrepareDocumentRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        if (_contentReader is null || _cryptographyService is null || _keyManagementService is null)
        {
            return Task.FromResult(
                PrepareDocumentResult.NotImplemented("Secure document preparation is not implemented yet."));
        }

        return PrepareCoreAsync(request, cancellationToken);
    }

    private async Task<PrepareDocumentResult> PrepareCoreAsync(
        PrepareDocumentRequest request,
        CancellationToken cancellationToken)
    {
        var streamResult = await _contentReader!.OpenReadAsync(request.SourcePath, cancellationToken);
        if (!streamResult.Succeeded)
        {
            return streamResult.Status switch
            {
                DocumentStreamStatus.SourceNotFound => PrepareDocumentResult.SourceNotFound(streamResult.FailureReason),
                DocumentStreamStatus.UnsupportedFormat => PrepareDocumentResult.UnsupportedFormat(streamResult.FailureReason),
                _ => PrepareDocumentResult.InvalidPayload(streamResult.FailureReason)
            };
        }

        if (streamResult.ContentType != DocumentContentType.PlainText)
        {
            await DisposeStreamAsync(streamResult.ContentStream);
            return PrepareDocumentResult.UnsupportedFormat("Only text/plain preparation is supported in the first secure document workflow.");
        }

        if (streamResult.ContentStream is null || streamResult.Name is null || streamResult.ContentType is null || streamResult.SizeInBytes is null)
        {
            return PrepareDocumentResult.InvalidPayload("Document reader returned an incomplete stream result.");
        }

        byte[] plaintext;
        await using (streamResult.ContentStream)
        {
            using var plaintextBuffer = new MemoryStream();
            await streamResult.ContentStream.CopyToAsync(plaintextBuffer, cancellationToken);
            plaintext = plaintextBuffer.ToArray();
        }

        var keyResult = await GetOrCreateActiveKeyAsync(cancellationToken);
        if (!keyResult.Succeeded || keyResult.KeyHandle is null)
        {
            return PrepareDocumentResult.InternalError(
                keyResult.FailureReason ?? "Active document key could not be created or loaded.");
        }

        var policy = new EncryptionPolicy(
            EncryptedPayloadVersion.Current,
            AlgorithmName.Aes256Gcm,
            keyResult.KeyHandle.Scope,
            request.AccessPolicy.TimeToLive,
            request.AccessPolicy.OneOpen);

        var encryptionResult = await _cryptographyService!.EncryptAsync(
            new EncryptionRequest(
                plaintext,
                keyResult.KeyHandle.KeyMaterial,
                keyResult.KeyHandle.KeyId,
                policy),
            cancellationToken);

        if (!encryptionResult.Succeeded ||
            encryptionResult.Ciphertext is null ||
            encryptionResult.Nonce is null ||
            encryptionResult.AuthenticationTag is null ||
            encryptionResult.PayloadVersion is null ||
            encryptionResult.AlgorithmName is null)
        {
            return PrepareDocumentResult.InvalidPayload(
                encryptionResult.FailureReason ?? "Document encryption failed.");
        }

        var descriptor = new SecureDocumentDescriptor(
            new SecureDocumentMetadata(
                new DocumentId(Guid.NewGuid().ToString("N")),
                streamResult.Name.Value,
                streamResult.ContentType.Value,
                streamResult.SizeInBytes.Value,
                DateTimeOffset.UtcNow),
            DocumentLifecycleState.Encrypted,
            request.AccessPolicy,
            policy);

        var encryptedPayload = new EncryptedDocumentPayload(
            encryptionResult.Ciphertext,
            encryptionResult.Nonce,
            encryptionResult.AuthenticationTag,
            keyResult.KeyHandle.KeyId,
            encryptionResult.PayloadVersion.Value,
            encryptionResult.AlgorithmName.Value);

        return PrepareDocumentResult.Success(descriptor, encryptedPayload);
    }

    private async Task<KeyManagementResult> GetOrCreateActiveKeyAsync(CancellationToken cancellationToken)
    {
        var keyResult = await _keyManagementService!.GetActiveKeyAsync(KeyScope.LocalUser, cancellationToken);
        return keyResult.Succeeded
            ? keyResult
            : await _keyManagementService.CreateKeyAsync(
                new CreateKeyRequest(KeyScope.LocalUser, AlgorithmName.Aes256Gcm),
                cancellationToken);
    }

    private static async ValueTask DisposeStreamAsync(Stream? stream)
    {
        if (stream is not null)
        {
            await stream.DisposeAsync();
        }
    }
}
