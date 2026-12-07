using System.Net;
using System.Text;
using System.Text.Json;
using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Infrastructure.Authentication;

namespace Aegis.Tests.Infrastructure;
[TestClass]
public sealed class DeviceAccessServiceTests
{
    [TestMethod]
    public async Task Missing_identity_does_not_read_create_sign_or_call_network()
    {
        var key = new Key(); var network = new Network(_ => throw new AssertFailedException());
        var service = new HttpDeviceAccessService(Client(network), key, new Sessions(), null);
        Assert.AreEqual("SignInElement", (await service.UpdateAsync(true)).State);
        Assert.AreEqual(0, key.Reads + key.Creates + key.Signs + network.Calls);
    }
    [TestMethod]
    public async Task Refresh_does_not_silently_create_a_lost_key()
    {
        var key = new Key { Missing = true }; var network = new Network(_ => throw new AssertFailedException());
        var service = new HttpDeviceAccessService(Client(network), key, new Sessions(), null);
        service.SetIdentity(new("@user:local", "fake-matrix-token"));
        Assert.AreEqual("NoKey", (await service.UpdateAsync()).State);
        Assert.AreEqual(0, key.Creates + key.Signs + network.Calls);
    }
    [TestMethod]
    public async Task Pending_rejected_and_revoked_states_never_sign_or_adopt_a_session()
    {
        foreach (var state in new[] { "Pending", "Rejected", "Revoked" })
        {
            var key = new Key(); var sessions = new Sessions();
            var network = new Network(_ => Reply(new { state }));
            var service = new HttpDeviceAccessService(Client(network), key, sessions, null);
            service.SetIdentity(new("@user:local", "fake-matrix-token"));
            Assert.AreEqual(state, (await service.UpdateAsync()).State);
            Assert.AreEqual(0, key.Signs + sessions.Adoptions);
            Assert.AreEqual(1, network.Calls);
        }
    }
    [TestMethod]
    public async Task Wrong_account_challenge_is_rejected_before_Hello_signature()
    {
        var key = new Key(); var sessions = new Sessions();
        var network = new Network(request => request.RequestUri!.AbsolutePath.EndsWith("status")
            ? Reply(new { state = "NotRegistered" })
            : Reply(new { challengeId = "c", accountId = "@attacker:local", keyId = "key", payload = Convert.ToBase64String(Encoding.UTF8.GetBytes("arbitrary")), expiresAt = DateTimeOffset.UtcNow.AddMinutes(1) }));
        var service = new HttpDeviceAccessService(Client(network), key, sessions, null);
        service.SetIdentity(new("@user:local", "fake-matrix-token"));
        Assert.AreEqual("InvalidChallenge", (await service.UpdateAsync(true)).State);
        Assert.AreEqual(0, key.Signs + sessions.Adoptions); Assert.AreEqual(2, network.Calls);
    }
    [TestMethod]
    public async Task Approved_poll_does_not_prompt_Hello_until_connect_is_requested()
    {
        var key = new Key(); var sessions = new Sessions();
        var network = new Network(_ => Reply(new { state = "Approved" }));
        var service = new HttpDeviceAccessService(Client(network), key, sessions, null);
        service.SetIdentity(new("@user:local", "fake-matrix-token"));
        Assert.AreEqual("Approved", (await service.UpdateAsync(connect: false)).State);
        Assert.AreEqual(0, key.Signs + sessions.Adoptions); Assert.AreEqual(1, network.Calls);
    }
    [TestMethod]
    public async Task Signed_registration_sends_only_proof_then_returns_pending_without_credentials()
    {
        var key = new Key(); var sessions = new Sessions();
        var network = new Network(request =>
        {
            var action = request.RequestUri!.Segments.Last();
            if (action == "status") return Reply(new { state = "NotRegistered" });
            if (action == "challenge") return ChallengeReply("register");
            Assert.AreEqual("complete", action); Assert.IsNull(request.Headers.Authorization);
            return Reply(new { state = "Pending" });
        });
        var service = new HttpDeviceAccessService(Client(network), key, sessions, null);
        service.SetIdentity(new("@user:local", "fake-matrix-token"));
        Assert.AreEqual("Pending", (await service.UpdateAsync(true)).State);
        Assert.AreEqual(1, key.Creates); Assert.AreEqual(1, key.Signs); Assert.AreEqual(0, sessions.Adoptions);
    }
    [TestMethod]
    public async Task Approved_signin_adopts_credentials_without_legacy_activation()
    {
        var key = new Key(); var sessions = new Sessions();
        var network = new Network(request => request.RequestUri!.Segments.Last() switch
        {
            "status" => Reply(new { state = "Approved" }),
            "challenge" => ChallengeReply("signin"),
            _ => Reply(new { state = "Connected", credentials = new DeviceSessionCredentials("@user:local", "session", "fake-access", DateTimeOffset.UtcNow.AddMinutes(15), "fake-refresh", DateTimeOffset.UtcNow.AddDays(1)) })
        });
        var service = new HttpDeviceAccessService(Client(network), key, sessions, null);
        service.SetIdentity(new("@user:local", "fake-matrix-token"));
        Assert.AreEqual("Connected", (await service.UpdateAsync()).State);
        Assert.AreEqual(1, key.Signs); Assert.AreEqual(1, sessions.Adoptions); Assert.AreEqual(0, key.Creates);
    }
    [TestMethod]
    public async Task Identity_change_during_challenge_prevents_signing_and_adoption()
    {
        var key = new Key(); var sessions = new Sessions(); HttpDeviceAccessService? service = null;
        var network = new Network(request =>
        {
            if (request.RequestUri!.Segments.Last() == "status") return Reply(new { state = "Approved" });
            service!.SetIdentity(new("@new:local", "different-synthetic-token"));
            return ChallengeReply("signin");
        });
        service = new HttpDeviceAccessService(Client(network), key, sessions, null);
        service.SetIdentity(new("@user:local", "fake-matrix-token"));
        Assert.AreEqual("SignInElement", (await service.UpdateAsync()).State);
        Assert.AreEqual(0, key.Signs + sessions.Adoptions);
    }
    private static HttpResponseMessage ChallengeReply(string purpose) => Reply(new
    {
        challengeId = "c", accountId = "@user:local", keyId = "key",
        payload = Convert.ToBase64String(Encoding.UTF8.GetBytes($"Aegis.DeviceAccess.v1\n{purpose}\nc\n@user:local\nkey\nPC\nrandom\nexpiry\n")),
        expiresAt = DateTimeOffset.UtcNow.AddMinutes(2)
    });
    private static HttpClient Client(Network network) => new(network) { BaseAddress = new Uri("https://kms.test") };
    private static HttpResponseMessage Reply(object body) => new(HttpStatusCode.OK)
        { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };
    private sealed class Network(Func<HttpRequestMessage, HttpResponseMessage> send) : HttpMessageHandler
    {
        public int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        { Calls++; return Task.FromResult(send(request)); }
    }
    private sealed class Key : IDeviceAccessKey
    {
        public int Reads, Creates, Signs; public bool Missing;
        public string Hostname => "PC";
        public Task<DeviceAccessPublicKey?> ReadAsync(string accountId) { Reads++; return Task.FromResult(Missing ? null : new DeviceAccessPublicKey("public", "key")); }
        public Task<DeviceAccessPublicKey?> CreateAsync(string accountId) { Creates++; return Task.FromResult<DeviceAccessPublicKey?>(new("public", "key")); }
        public Task<string?> SignAsync(string accountId, string payload) { Signs++; return Task.FromResult<string?>("signature"); }
    }
    private sealed class Sessions : IKmsSessionManager
    {
        public int Adoptions;
        public bool IsConfigured => true;
        public bool HasActiveSession => false;
        public string? AccountId => null;
        public Task<KmsSessionActivationResult> ActivateAsync(string code, string? deviceLabel = null, CancellationToken cancellationToken = default) => throw new AssertFailedException();
        public ValueTask<string?> GetAccessTokenAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult<string?>(null);
        public Task<bool> AcceptDeviceSessionAsync(DeviceSessionCredentials credentials, CancellationToken ct = default) { Adoptions++; return Task.FromResult(true); }
        public void Clear() { }
    }
}
