using System.Net.Http.Json;
using System.Text.Json;
using Aegis.Application.Abstractions.SecureFiles;

namespace Aegis.Infrastructure.SecureFiles;

public sealed class InMemoryHttpKmsSessionManager : IKmsSessionManager, IDisposable
{
    private readonly HttpClient? _http;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private int _generation;
    private string? _accessToken;
    private DateTimeOffset _accessExpiresAt;
    private string? _refreshCredential;
    private DateTimeOffset _refreshExpiresAt;

    public InMemoryHttpKmsSessionManager(HttpClient? http) => _http = http;
    public bool IsConfigured => _http?.BaseAddress is not null;
    public bool HasActiveSession => _accessToken is not null && _accessExpiresAt > DateTimeOffset.UtcNow;
    public string? AccountId { get; private set; }

    public async Task<KmsSessionActivationResult> ActivateAsync(string activationCode, string? deviceLabel = null,
        CancellationToken cancellationToken = default)
    {
        if (!IsConfigured) return new(KmsSessionStatus.NotConfigured, FailureReason: "KMS endpoint is not configured.");
        if (string.IsNullOrWhiteSpace(activationCode) || activationCode.Length > 512)
            return new(KmsSessionStatus.InvalidActivationCode, FailureReason: "Activation code is invalid.");
        var generation = _generation;
        var operation = Guid.NewGuid();
        var envelope = await SendAsync("/kms/v1/activation/exchange",
            new ActivationRequest(activationCode, deviceLabel, operation), operation, cancellationToken);
        return generation == _generation ? Apply(envelope) : new(KmsSessionStatus.AccountUnavailable);
    }

    public async ValueTask<string?> GetAccessTokenAsync(CancellationToken cancellationToken = default)
    {
        if (_accessToken is not null && _accessExpiresAt > DateTimeOffset.UtcNow.AddSeconds(30)) return _accessToken;
        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (_accessToken is not null && _accessExpiresAt > DateTimeOffset.UtcNow.AddSeconds(30)) return _accessToken;
            if (_refreshCredential is null || _refreshExpiresAt <= DateTimeOffset.UtcNow || !IsConfigured)
            { ClearCore(); return null; }
            var generation = _generation;
            var operation = Guid.NewGuid();
            var envelope = await SendAsync("/kms/v1/sessions/refresh",
                new RefreshRequest(_refreshCredential, operation), operation, cancellationToken);
            return generation == _generation && Apply(envelope).Succeeded ? _accessToken : null;
        }
        finally { _gate.Release(); }
    }

    public async Task<bool> AcceptDeviceSessionAsync(DeviceSessionCredentials credentials, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct);
        try
        {
            if (!IsConfigured || string.IsNullOrWhiteSpace(credentials.AccessToken) ||
                string.IsNullOrWhiteSpace(credentials.RefreshCredential) || credentials.AccessTokenExpiresAt <= DateTimeOffset.UtcNow ||
                credentials.RefreshCredentialExpiresAt <= credentials.AccessTokenExpiresAt) { ClearCore(); return false; }
            _accessToken = credentials.AccessToken; _accessExpiresAt = credentials.AccessTokenExpiresAt;
            _refreshCredential = credentials.RefreshCredential; _refreshExpiresAt = credentials.RefreshCredentialExpiresAt;
            AccountId = credentials.AccountId; return true;
        }
        finally { _gate.Release(); }
    }

    public void Clear() { Interlocked.Increment(ref _generation); ClearCore(); }
    public void Dispose() { ClearCore(); _gate.Dispose(); _http?.Dispose(); }

    private async Task<Envelope<SessionData>> SendAsync(string path, object body, Guid operation,
        CancellationToken cancellationToken)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = JsonContent.Create(body) };
            request.Headers.TryAddWithoutValidation("Idempotency-Key", operation.ToString("D"));
            using var response = await _http!.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            return await response.Content.ReadFromJsonAsync<Envelope<SessionData>>(
                new JsonSerializerOptions(JsonSerializerDefaults.Web), cancellationToken)
                ?? new("failed", null, new("temporarily_unavailable", true));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception exception) when (exception is HttpRequestException or JsonException or NotSupportedException)
        { return new("failed", null, new("temporarily_unavailable", true)); }
    }

    private KmsSessionActivationResult Apply(Envelope<SessionData> envelope)
    {
        if (envelope.Data is { } data)
        {
            _accessToken = data.AccessToken; _accessExpiresAt = data.AccessTokenExpiresAt;
            _refreshCredential = data.RefreshCredential; _refreshExpiresAt = data.RefreshCredentialExpiresAt;
            AccountId = data.AccountId;
            return new(KmsSessionStatus.Active, data.AccountId);
        }
        ClearCore();
        return envelope.Error?.Code switch
        {
            "activation_invalid" => new(KmsSessionStatus.InvalidActivationCode, FailureReason: "Activation code is invalid or already used."),
            "activation_expired" => new(KmsSessionStatus.Expired, FailureReason: "Activation code has expired."),
            "account_unavailable" => new(KmsSessionStatus.AccountUnavailable, FailureReason: "KMS account is unavailable."),
            _ => new(KmsSessionStatus.TemporarilyUnavailable, FailureReason: "KMS is temporarily unavailable.")
        };
    }

    private void ClearCore()
    {
        _accessToken = null; _refreshCredential = null; AccountId = null;
        _accessExpiresAt = default; _refreshExpiresAt = default;
    }

    private sealed record ActivationRequest(string ActivationCode, string? DeviceLabel, Guid OperationId);
    private sealed record RefreshRequest(string RefreshCredential, Guid OperationId);
    private sealed record SessionData(string AccountId, string SessionId, string AccessToken,
        DateTimeOffset AccessTokenExpiresAt, string RefreshCredential, DateTimeOffset RefreshCredentialExpiresAt);
    private sealed record ApiError(string Code, bool Retryable);
    private sealed record Envelope<T>(string Status, T? Data, ApiError? Error);
}
