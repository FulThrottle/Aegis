using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;

namespace Aegis.Infrastructure.SecureFiles;

public sealed class HttpKmsPolicyClient : IKmsPolicyClient
{
    private const string AuthorizePath = "/kms/v1/documents/authorize-open";
    private const string BeginPath = "/kms/v1/documents/registrations";
    private const string CompletePath = "/kms/v1/documents/registrations/complete";
    private const string ConfirmPath = "/kms/v1/documents/delivery/confirm";
    private const string FailPath = "/kms/v1/documents/delivery/fail";
    private readonly HttpClient _http;
    private readonly PinnedRecipientKeyTrust? _recipientTrust;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, AuthorizeOpenRequest> _operations = new();
    private readonly IKmsAccessTokenProvider _tokens;

    public HttpKmsPolicyClient(HttpClient http, IKmsAccessTokenProvider tokens, bool allowLoopbackHttp = false, PinnedRecipientKeyTrust? recipientTrust = null)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(tokens);
        if (http.BaseAddress is null ||
            (http.BaseAddress.Scheme != Uri.UriSchemeHttps &&
             !(allowLoopbackHttp && http.BaseAddress.Scheme == Uri.UriSchemeHttp && http.BaseAddress.IsLoopback)))
        {
            throw new ArgumentException("KMS requires HTTPS; HTTP is allowed only for an explicitly enabled loopback test endpoint.", nameof(http));
        }
        _recipientTrust = recipientTrust;
        _http = http;
        _tokens = tokens;
    }

    public async Task<KmsReleaseResult> AuthorizeOpenAsync(AuthorizeOpenRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.PackageDigest is null || !Guid.TryParseExact(request.OperationId.Value, "D", out var operationId))
            return KmsReleaseResult.Failure(KmsAccessStatus.AccessDenied, "The authorization request is invalid.");

        if (_operations.Count >= 128) _operations.Clear();
        _operations[request.OperationId.Value] = request;
        var token = await _tokens.GetAccessTokenAsync(cancellationToken);
        if (string.IsNullOrWhiteSpace(token))
            return KmsReleaseResult.Failure(KmsAccessStatus.AccessDenied, "An authenticated KMS session is required.");

        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Post, AuthorizePath);
            message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            message.Headers.TryAddWithoutValidation("Idempotency-Key", operationId.ToString("D"));
            message.Content = JsonContent.Create(new WireAuthorizeRequest(
                request.DocumentId.Value,
                request.GrantReference.Value,
                request.PackageDigest,
                request.PolicyDigest.Value,
                request.RegistrationContextDigest.Value,
                operationId));
            using var response = await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            var envelope = await response.Content.ReadFromJsonAsync<WireEnvelope<WireReleaseResponse>>(
                new JsonSerializerOptions(JsonSerializerDefaults.Web), cancellationToken);
            if (response.IsSuccessStatusCode && envelope?.Status == "succeeded" && envelope.Data is { } data
                && data.WrappingAlgorithm == LocalRecipientKeyStore.Algorithm && !string.IsNullOrWhiteSpace(data.WrappingKeyId)
                && TryDecodeKey(data.ReleaseMaterial, out var key))
            {
                try { return KmsReleaseResult.MaterialReady(new ReleaseMaterial(data.ReleaseSessionId, data.ExpiresAt, key, data.WrappingKeyId, data.WrappingAlgorithm)); }
                finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(key); }
            }
            return KmsReleaseResult.Failure(Map(envelope?.Error?.Code, response.StatusCode));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception exception) when (exception is HttpRequestException or JsonException or NotSupportedException)
        {
            return KmsReleaseResult.Failure(KmsAccessStatus.TemporarilyUnavailable, "The KMS is temporarily unavailable.");
        }
    }

    public async Task<ProtectedDocumentStatusSnapshot?> ReadStatusAsync(DocumentId documentId, CancellationToken cancellationToken = default)
    {
        var token = await _tokens.GetAccessTokenAsync(cancellationToken);
        if (string.IsNullOrWhiteSpace(token)) return null;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, "/kms/v1/documents/" + Uri.EscapeDataString(documentId.Value) + "/status");
            message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var response = await _http.SendAsync(message, cancellationToken);
            if (!response.IsSuccessStatusCode) return null;
            var envelope = await response.Content.ReadFromJsonAsync<WireEnvelope<ProtectedDocumentStatusSnapshot>>(cancellationToken);
            return envelope?.Status == "succeeded" ? envelope.Data : null;
        }
        catch (Exception e) when (e is HttpRequestException or JsonException or NotSupportedException) { return null; }
    }

    public Task<KmsReleaseResult> RetryReleaseAsync(DocumentId documentId, OperationId operationId, CancellationToken cancellationToken = default) =>
        _operations.TryGetValue(operationId.Value, out var original) && original.DocumentId == documentId
            ? AuthorizeOpenAsync(original, cancellationToken)
            : Task.FromResult(KmsReleaseResult.Failure(KmsAccessStatus.AccessDenied, "Retry the original authorization operation."));
    public async Task<KmsBeginRegistrationResult> BeginProtectedDocumentRegistrationAsync(BeginProtectedDocumentRegistrationRequest request, CancellationToken cancellationToken = default)
    {
        var expiry = request.AccessPolicy.ExpiresAt ??
            (request.AccessPolicy.TimeToLive is { } ttl ? DateTimeOffset.UtcNow.Add(ttl) : (DateTimeOffset?)null);
        if (expiry is null || !Guid.TryParseExact(request.OperationId.Value, "D", out var operation))
            return KmsBeginRegistrationResult.Failure(KmsMutationStatus.InvalidState, "A bounded expiry and UUID operation are required.");
        var envelope = await SendWithOneRetryAsync<WireRegistrationResponse>(BeginPath, operation,
            new WireBeginRequest(request.RecipientId, 3, request.ContentType.Value, request.CiphertextLength,
                expiry.Value, request.AccessPolicy.OneOpen, operation,
                checked((int)(request.AccessPolicy.TimeToLive ?? TimeSpan.FromMinutes(15)).TotalSeconds)), cancellationToken);
        if (envelope.Status == "succeeded" && envelope.Data is { } data)
        {
            var registration = new PendingDocumentRegistration(data.RegistrationId,
                new SecurePackageDescriptor(new DocumentId(data.DocumentId), new GrantReference(data.GrantReference),
                    new PolicyDigest(data.PolicyDigest), new RegistrationContextDigest(data.RegistrationContextDigest)),
                data.CreatedAt, data.ExpiresAt, data.WrappingKeyId, data.WrappingAlgorithm, data.WrappingPublicKey);
            if (_recipientTrust is not null && !await _recipientTrust.VerifyAsync(request.RecipientId, registration, cancellationToken))
                return KmsBeginRegistrationResult.Failure(KmsMutationStatus.AccessDenied, "Recipient key verification failed or the pinned key changed.");
            return KmsBeginRegistrationResult.Success(registration);
        }
        return KmsBeginRegistrationResult.Failure(MapMutation(envelope.Error?.Code), "KMS registration could not begin.");
    }

    public async Task<KmsMutationResult> RegisterProtectedDocumentAsync(RegisterProtectedDocumentRequest request, CancellationToken cancellationToken = default)
    {
        if (!Guid.TryParseExact(request.OperationId.Value, "D", out var operation) || request.WrappedDataKey.WrappingKeyId is null)
            return KmsMutationResult.Failure(KmsMutationStatus.InvalidState);
        var wrapped = ToBase64Url(request.WrappedDataKey.Content);
        var envelope = await SendWithOneRetryAsync<WireReceipt>(CompletePath, operation, new WireCompleteRequest(
            request.RegistrationId, request.Descriptor.DocumentId.Value, request.Descriptor.GrantReference.Value,
            request.WrappedDataKey.WrappingKeyId, request.WrappedDataKey.WrappingAlgorithm, wrapped,
            request.PackageDigest, request.AadDigest, request.Descriptor.PolicyDigest.Value, operation), cancellationToken);
        return envelope.Data is not null ? KmsMutationResult.Success() : KmsMutationResult.Failure(MapMutation(envelope.Error?.Code));
    }

    public Task<KmsMutationResult> ConfirmProtectedDeliveryAsync(ConfirmProtectedDeliveryRequest request, CancellationToken cancellationToken = default) =>
        SendDeliveryAsync(ConfirmPath, request.DocumentId, request.GrantReference, request.DeliveryReceiptReference, request.OperationId, cancellationToken);

    public Task<KmsMutationResult> ReportProtectedDeliveryFailureAsync(ReportProtectedDeliveryFailureRequest request, CancellationToken cancellationToken = default) =>
        SendDeliveryAsync(FailPath, request.DocumentId, request.GrantReference, request.FailureCategory, request.OperationId, cancellationToken);
    public async Task<KmsMutationResult> RevokeProtectedDocumentAsync(RevokeProtectedDocumentRequest request, CancellationToken cancellationToken = default)
    {
        if (!Guid.TryParseExact(request.OperationId.Value, "D", out var operation)) return KmsMutationResult.Failure(KmsMutationStatus.InvalidState);
        var result = await SendAsync<WireReceipt>("/kms/v1/documents/revoke", operation,
            new { DocumentId=request.DocumentId.Value, GrantReference=request.GrantReference.Value, request.ReasonCategory, OperationId=operation }, cancellationToken);
        return result.Status == "succeeded" && result.Data is not null ? KmsMutationResult.Success() : KmsMutationResult.Failure(MapMutation(result.Error?.Code));
    }

    private static bool TryDecodeKey(string value, out byte[] key)
    {
        key = [];
        if (value is null || value.Length > 1024) return false;
        try
        {
            key = Convert.FromBase64String(value.Replace('-', '+').Replace('_', '/') + new string('=', (4 - value.Length % 4) % 4));
            return key.Length is >= 256 and <= 512;
        }
        catch (FormatException) { return false; }
    }

    private static KmsAccessStatus Map(string? code, HttpStatusCode status) => code switch
    {
        "expired" => KmsAccessStatus.Expired,
        "revoked" => KmsAccessStatus.Revoked,
        "already_redeemed" => KmsAccessStatus.AlreadyRedeemed,
        "idempotency_conflict" => KmsAccessStatus.IdempotencyConflict,
        "provider_unavailable" or "temporarily_unavailable" => KmsAccessStatus.TemporarilyUnavailable,
        "document_unavailable" => KmsAccessStatus.NotYetAvailable,
        _ when status == HttpStatusCode.ServiceUnavailable => KmsAccessStatus.TemporarilyUnavailable,
        _ => KmsAccessStatus.AccessDenied
    };

    private async Task<KmsMutationResult> SendDeliveryAsync(string path, DocumentId documentId,
        GrantReference grant, string reference, OperationId operationId, CancellationToken cancellationToken)
    {
        if (!Guid.TryParseExact(operationId.Value, "D", out var operation)) return KmsMutationResult.Failure(KmsMutationStatus.InvalidState);
        var envelope = await SendAsync<WireReceipt>(path, operation,
            new WireDeliveryRequest(documentId.Value, grant.Value, reference, operation), cancellationToken);
        return envelope.Data is not null ? KmsMutationResult.Success() : KmsMutationResult.Failure(MapMutation(envelope.Error?.Code));
    }

    private async Task<WireEnvelope<T>> SendAsync<T>(string path, Guid operation, object body, CancellationToken cancellationToken)
    {
        var token = await _tokens.GetAccessTokenAsync(cancellationToken);
        if (string.IsNullOrWhiteSpace(token)) return new("v1", "failed", default, new("session_invalid", false), default, string.Empty);
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Post, path);
            message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            message.Headers.TryAddWithoutValidation("Idempotency-Key", operation.ToString("D"));
            message.Content = JsonContent.Create(body);
            using var response = await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            return await response.Content.ReadFromJsonAsync<WireEnvelope<T>>(new JsonSerializerOptions(JsonSerializerDefaults.Web), cancellationToken)
                ?? new("v1", "failed", default, new("temporarily_unavailable", true), default, string.Empty);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception exception) when (exception is HttpRequestException or JsonException or NotSupportedException)
        { return new("v1", "failed", default, new("temporarily_unavailable", true), default, string.Empty); }
    }

    private async Task<WireEnvelope<T>> SendWithOneRetryAsync<T>(string path, Guid operation, object body,
        CancellationToken cancellationToken)
    {
        var first = await SendAsync<T>(path, operation, body, cancellationToken);
        return first.Data is null && first.Error?.Retryable == true
            ? await SendAsync<T>(path, operation, body, cancellationToken)
            : first;
    }

    private static KmsMutationStatus MapMutation(string? code) => code switch
    {
        "idempotency_conflict" => KmsMutationStatus.IdempotencyConflict,
        "registration_unavailable" or "document_unavailable" => KmsMutationStatus.NotFound,
        "account_unavailable" or "session_invalid" => KmsMutationStatus.AccessDenied,
        "invalid_request" => KmsMutationStatus.InvalidState,
        _ => KmsMutationStatus.TemporarilyUnavailable
    };

    private static string ToBase64Url(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+','-').Replace('/','_');

    private sealed record WireAuthorizeRequest(string DocumentId, string GrantReference, string PackageDigest,
        string PolicyDigest, string RegistrationContextDigest, Guid OperationId);
    private sealed record WireReleaseResponse(string ReleaseSessionId, string ReleaseMaterial, DateTimeOffset ExpiresAt, string? WrappingKeyId, string? WrappingAlgorithm);
    private sealed record WireError(string Code, bool Retryable);
    private sealed record WireBeginRequest(string RecipientId, int PackageVersion, string ContentType, long CiphertextLength,
        DateTimeOffset ExpiresAt, bool OneOpen, Guid OperationId, int TimeToLiveSeconds);
    private sealed record WireRegistrationResponse(string RegistrationId, string DocumentId, string GrantReference,
        string PolicyDigest, string RegistrationContextDigest, string WrappingKeyId, string WrappingAlgorithm,
        string WrappingPublicKey, DateTimeOffset CreatedAt, DateTimeOffset ExpiresAt);
    private sealed record WireCompleteRequest(string RegistrationId, string DocumentId, string GrantReference,
        string WrappingKeyId, string WrappingAlgorithm, string WrappedDataKey, string PackageDigest, string AadDigest,
        string PolicyDigest, Guid OperationId);
    private sealed record WireDeliveryRequest(string DocumentId, string GrantReference, string ReferenceOrFailureCategory, Guid OperationId);
    private sealed record WireReceipt(string ReceiptId, string State);
    private sealed record WireEnvelope<T>(string ApiVersion, string Status, T? Data, WireError? Error,
        DateTimeOffset ServerTime, string CorrelationId);
}
