using System.Security.Cryptography;
using Aegis.Kms.Application.Policies;
using Aegis.Kms.Application.Sessions;
using Aegis.Kms.Infrastructure.Persistence;
using Aegis.Kms.Infrastructure.Sessions;
using Microsoft.Data.Sqlite;

namespace Aegis.Kms.Tests;
[TestClass]
public sealed class DeviceAccessTests
{
    [TestMethod]
    public async Task Registration_requires_proof_then_admin_approval_and_repeat_login_needs_no_new_approval()
    {
        await using var f = await Fixture.Create();
        var pending = await f.Prove("register");
        Assert.AreEqual("Pending", pending.State); Assert.IsNull(pending.Credentials);
        Assert.AreEqual("Pending", (await f.Prove("signin")).State);
        Assert.IsTrue(await f.Store.DecideAsync(f.KeyId, "approve", "admin"));
        var first = await f.Prove("signin");
        Assert.AreEqual("Connected", first.State); Assert.IsNotNull(first.Credentials);
        Assert.IsNotNull(await f.Sessions.AuthenticateAsync(first.Credentials.AccessToken));
        var again = await f.Prove("signin", "renamed-PC");
        Assert.AreEqual("Connected", again.State);
        Assert.IsNull(await f.Sessions.AuthenticateAsync(first.Credentials.AccessToken));
        Assert.IsNotNull(await f.Sessions.AuthenticateAsync(again.Credentials!.AccessToken));
        var rows = await f.Store.ListAsync(); Assert.HasCount(1, rows);
        Assert.AreEqual("renamed-PC", rows[0].Hostname); Assert.AreEqual("Approved", rows[0].State);
    }
    [TestMethod]
    public async Task Invalid_signature_burns_challenge_and_replay_cannot_register()
    {
        await using var f = await Fixture.Create();
        var c = await f.Begin("register");
        Assert.AreEqual("InvalidSignature", (await f.Store.CompleteAsync(c.ChallengeId, "AA==")).State);
        Assert.AreEqual("InvalidChallenge", (await f.Store.CompleteAsync(c.ChallengeId, f.Sign(c))).State);
        Assert.IsEmpty(await f.Store.ListAsync());
    }
    [TestMethod]
    public async Task Expiry_equality_and_concurrent_replay_have_no_extra_winner()
    {
        await using var f = await Fixture.Create();
        var expired = await f.Begin("register"); f.Clock.UtcNow = expired.ExpiresAt;
        Assert.AreEqual("InvalidChallenge", (await f.Store.CompleteAsync(expired.ChallengeId, f.Sign(expired))).State);
        var fresh = await f.Begin("register"); var signature = f.Sign(fresh);
        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => f.Store.CompleteAsync(fresh.ChallengeId, signature)));
        Assert.AreEqual(1, results.Count(x => x.State == "Pending"));
        Assert.AreEqual(7, results.Count(x => x.State == "InvalidChallenge"));
    }
    [TestMethod]
    public async Task Revocation_invalidates_access_refresh_and_future_signin_without_reapproving()
    {
        await using var f = await Fixture.Create(); await f.Prove("register");
        await f.Store.DecideAsync(f.KeyId, "approve", "admin");
        var login = (await f.Prove("signin")).Credentials!;
        var refreshed = await f.Sessions.RefreshAsync(new(login.RefreshCredential, Guid.NewGuid()));
        Assert.AreEqual(SessionMutationStatus.Succeeded, refreshed.Status);
        Assert.IsTrue(await f.Store.DecideAsync(f.KeyId, "revoke", "admin"));
        Assert.IsNull(await f.Sessions.AuthenticateAsync(refreshed.Credentials!.AccessToken));
        Assert.AreEqual(SessionMutationStatus.SessionInvalidOrExpired,
            (await f.Sessions.RefreshAsync(new(refreshed.Credentials.RefreshCredential, Guid.NewGuid()))).Status);
        Assert.AreEqual("Revoked", (await f.Prove("signin")).State);
        Assert.IsFalse(await f.Store.DecideAsync(f.KeyId, "approve", "admin"));
    }
    [TestMethod]
    public async Task Pending_enrollment_blocks_legacy_activation_and_revokes_unbound_sessions()
    {
        await using var f = await Fixture.Create();
        var code = await f.Sessions.IssueActivationCodeAsync(new(Fixture.Account, "admin", TimeSpan.FromMinutes(5)));
        var legacy = await f.Sessions.ExchangeActivationCodeAsync(new(code.ActivationCode!, "legacy", Guid.NewGuid()));
        var unused = await f.Sessions.IssueActivationCodeAsync(new(Fixture.Account, "admin", TimeSpan.FromMinutes(5)));
        await f.Prove("register");
        Assert.IsNull(await f.Sessions.AuthenticateAsync(legacy.Credentials!.AccessToken));
        Assert.AreEqual(SessionMutationStatus.AccountUnavailable,
            (await f.Sessions.ExchangeActivationCodeAsync(new(unused.ActivationCode!, null, Guid.NewGuid()))).Status);
    }
    [TestMethod]
    public async Task Key_is_account_bound_new_key_stays_pending_and_rejection_is_terminal()
    {
        await using var f = await Fixture.Create(); await f.Prove("register");
        await f.Sessions.ProvisionAccountAsync("@other:aegis.localhost");
        Assert.IsNull(await f.Store.BeginAsync("@other:aegis.localhost", f.Public, "PC", "register"));
        Assert.IsNull(await f.Store.ReadAsync("@other:aegis.localhost", f.KeyId));
        await f.Store.DecideAsync(f.KeyId, "approve", "admin");
        using var replacement = RSA.Create(2048);
        var c = await f.Store.BeginAsync(Fixture.Account, Convert.ToBase64String(replacement.ExportSubjectPublicKeyInfo()), "PC", "register");
        var signature = Convert.ToBase64String(replacement.SignData(Convert.FromBase64String(c!.Payload), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.AreEqual("Pending", (await f.Store.CompleteAsync(c.ChallengeId, signature)).State);
        Assert.IsTrue(await f.Store.DecideAsync(c.KeyId, "reject", "admin"));
        Assert.IsFalse(await f.Store.DecideAsync(c.KeyId, "approve", "admin"));
    }
    [TestMethod]
    public async Task Challenge_limits_and_public_key_validation_fail_closed()
    {
        await using var f = await Fixture.Create();
        Assert.IsNull(await f.Store.BeginAsync(Fixture.Account, "not-a-key", "PC", "register"));
        Assert.IsNull(await f.Store.BeginAsync(Fixture.Account, f.Public, "PC\nforged", "register"));
        Assert.IsNull(await f.Store.BeginAsync("@unknown:local", f.Public, "PC", "register"));
        for (var i = 0; i < 5; i++) Assert.IsNotNull(await f.Begin("register"));
        Assert.IsNull(await f.Store.BeginAsync(Fixture.Account, f.Public, "PC", "register"));
    }
    private sealed class Clock : IServerClock { public DateTimeOffset UtcNow { get; set; } = DateTimeOffset.UtcNow; }
    private sealed class Fixture : IAsyncDisposable
    {
        public const string Account = "@user:aegis.localhost";
        private readonly string directory = Path.Combine(Path.GetTempPath(), "AegisDeviceTests", Guid.NewGuid().ToString("N"));
        private readonly RSA rsa = RSA.Create(2048);
        public Clock Clock { get; } = new();
        public SqliteDeviceAccessStore Store { get; private set; } = null!;
        public SqliteAccountSessionService Sessions { get; private set; } = null!;
        public string Public => Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        public string KeyId => Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo()));
        public static async Task<Fixture> Create()
        {
            var f = new Fixture(); Directory.CreateDirectory(f.directory);
            var options = TestDatabase.Create(Path.Combine(f.directory, "test.db"));
            await new SqliteKmsSchema(options).InitializeAsync();
            var revisions = new FileMonotonicSecurityRevisionStore(Path.Combine(f.directory, "revision"));
            f.Sessions = new(options, f.Clock, revisions); f.Store = new(options, f.Clock, revisions);
            await f.Sessions.ProvisionAccountAsync(Account); return f;
        }
        public async Task<DeviceAccessChallenge> Begin(string purpose, string host = "PC") =>
            (await Store.BeginAsync(Account, Public, host, purpose))!;
        public string Sign(DeviceAccessChallenge c) => Convert.ToBase64String(rsa.SignData(Convert.FromBase64String(c.Payload), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        public async Task<DeviceAccessCompletion> Prove(string purpose, string host = "PC")
        { var c = await Begin(purpose, host); return await Store.CompleteAsync(c.ChallengeId, Sign(c)); }
        public ValueTask DisposeAsync() { rsa.Dispose(); SqliteConnection.ClearAllPools(); Directory.Delete(directory, true); return ValueTask.CompletedTask; }
    }
}
