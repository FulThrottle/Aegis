using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.SecureFiles;

namespace Aegis.Infrastructure.Authentication;

public sealed class HttpDeviceAccessService(HttpClient? http, IDeviceAccessKey key,
    IKmsSessionManager sessions, IRecipientIdentityEnrollment? enrollment) : IDeviceAccessService
{
    private DeviceAccessIdentity? _identity;
    private int _generation;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    public void SetIdentity(DeviceAccessIdentity? identity)
    {
        if (_identity == identity) return;
        _identity = identity; _generation++; sessions.Clear();
    }
    public void Disconnect() { _identity = null; _generation++; sessions.Clear(); }
    private DeviceAccessState State(string value) => new(value, key.Hostname, _identity?.AccountId);
    public async Task<DeviceAccessState> UpdateAsync(bool createKey = false, bool connect = true, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct);
        var version = _generation;
        try
        {
            if (_identity is not { } identity) return State("SignInElement");
            if (http?.BaseAddress is null) return State("NotConfigured");
            var local = createKey ? await key.CreateAsync(identity.AccountId) : await key.ReadAsync(identity.AccountId);
            if (version != _generation) return State("SignInElement");
            if (local is null) return State("NoKey");
            var status = await Post<RemoteState>("status", new { local.KeyId }, identity.AccessToken, ct);
            if (version != _generation) return State("SignInElement");
            var state = status.State;
            if (state == "NotRegistered" && !createKey) return State("NotRegistered");
            if (state == "NotRegistered")
            {
                var result = await Prove(identity, local, "register", version, ct);
                return State(result.State);
            }
            if (state != "Approved") { sessions.Clear(); return State(state); }
            if (sessions.AccountId == identity.AccountId && await sessions.GetAccessTokenAsync(ct) is not null)
                return version == _generation ? State("Connected") : State("SignInElement");
            if (!connect) return State("Approved");
            var login = await Prove(identity, local, "signin", version, ct);
            if (version != _generation) return State("SignInElement");
            if (login.State != "Connected" || login.Credentials?.AccountId != identity.AccountId) { sessions.Clear(); return State(login.State); }
            if (!await sessions.AcceptDeviceSessionAsync(login.Credentials, ct)) return State("Unavailable");
            if (version != _generation) { sessions.Clear(); return State("SignInElement"); }
            if (enrollment is not null && !await enrollment.EnrollAsync(ct)) { sessions.Clear(); return State("RecipientEnrollmentFailed"); }
            if (version != _generation) { sessions.Clear(); return State("SignInElement"); }
            return State("Connected");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { sessions.Clear(); return State("Unavailable"); }
        finally { _gate.Release(); }
    }
    private async Task<Completion> Prove(DeviceAccessIdentity identity, DeviceAccessPublicKey local, string purpose, int version, CancellationToken ct)
    {
        var challenge = await Post<Challenge>("challenge", new { local.PublicKey, key.Hostname, Purpose = purpose }, identity.AccessToken, ct);
        // Validate the intended account/key/purpose and freshness before asking Windows to sign.
        var payload = Encoding.UTF8.GetString(Convert.FromBase64String(challenge.Payload));
        if (version != _generation || challenge.AccountId != identity.AccountId || challenge.KeyId != local.KeyId ||
            challenge.ExpiresAt <= DateTimeOffset.UtcNow || challenge.ExpiresAt > DateTimeOffset.UtcNow.AddMinutes(3) ||
            !payload.StartsWith($"Aegis.DeviceAccess.v1\n{purpose}\n{challenge.ChallengeId}\n{identity.AccountId}\n{local.KeyId}\n{key.Hostname}\n", StringComparison.Ordinal))
            return new("InvalidChallenge");
        var signature = await key.SignAsync(identity.AccountId, challenge.Payload);
        if (signature is null || version != _generation) return new("AuthenticationFailed");
        return await Post<Completion>("complete", new { challenge.ChallengeId, Signature = signature }, null, ct);
    }
    private async Task<T> Post<T>(string action, object body, string? token, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, "/v1/device-access/" + action) { Content = JsonContent.Create(body) };
        if (token is not null) message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await http!.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, ct);
        response.EnsureSuccessStatusCode();
        await response.Content.LoadIntoBufferAsync(32768);
        return JsonSerializer.Deserialize<T>(await response.Content.ReadAsStringAsync(ct), Json) ?? throw new JsonException();
    }
    private sealed record RemoteState(string State);
    private sealed record Challenge(string ChallengeId, string Payload, string AccountId, string KeyId, DateTimeOffset ExpiresAt);
    private sealed record Completion(string State, DeviceSessionCredentials? Credentials = null);
}
