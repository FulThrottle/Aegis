using Aegis.Kms.Application.Policies;
using Aegis.Kms.Application.Sessions;
using Aegis.Kms.Infrastructure.Persistence;
using Aegis.Kms.Infrastructure.Sessions;
using Microsoft.Data.Sqlite;

namespace Aegis.Kms.Tests;

[TestClass]
public sealed class SqliteAccountSessionServiceTests
{
    [TestMethod]
    public async Task Activation_code_is_single_use_and_credentials_authenticate()
    {
        await using var context = await SessionTestContext.CreateAsync();
        var issued = await context.IssueAsync();

        var first = await context.Service.ExchangeActivationCodeAsync(new(
            issued.ActivationCode!, "Office PC", Guid.NewGuid()));
        var replay = await context.Service.ExchangeActivationCodeAsync(new(
            issued.ActivationCode!, "Office PC", Guid.NewGuid()));

        Assert.AreEqual(SessionMutationStatus.Succeeded, first.Status);
        Assert.IsNotNull(first.Credentials);
        Assert.IsNotNull(await context.Service.AuthenticateAsync(first.Credentials.AccessToken));
        Assert.AreEqual(SessionMutationStatus.CodeInvalidOrConsumed, replay.Status);
        Assert.IsNull(replay.Credentials);
    }

    [TestMethod]
    public async Task Concurrent_activation_has_exactly_one_winner()
    {
        await using var context = await SessionTestContext.CreateAsync();
        var issued = await context.IssueAsync();
        var tasks = Enumerable.Range(0, 16)
            .Select(_ => context.Service.ExchangeActivationCodeAsync(new(
                issued.ActivationCode!, null, Guid.NewGuid())))
            .ToArray();

        var results = await Task.WhenAll(tasks);

        Assert.AreEqual(1, results.Count(result => result.Status == SessionMutationStatus.Succeeded));
        Assert.AreEqual(15, results.Count(result => result.Status == SessionMutationStatus.CodeInvalidOrConsumed));
    }

    [TestMethod]
    public async Task New_recovery_activation_replaces_old_session()
    {
        await using var context = await SessionTestContext.CreateAsync();
        var firstCode = await context.IssueAsync();
        var first = await context.Service.ExchangeActivationCodeAsync(new(
            firstCode.ActivationCode!, "Old PC", Guid.NewGuid()));
        var recoveryCode = await context.IssueAsync();
        var replacement = await context.Service.ExchangeActivationCodeAsync(new(
            recoveryCode.ActivationCode!, "Replacement PC", Guid.NewGuid()));

        Assert.AreEqual(SessionMutationStatus.Succeeded, replacement.Status);
        Assert.IsNull(await context.Service.AuthenticateAsync(first.Credentials!.AccessToken));
        var authenticated = await context.Service.AuthenticateAsync(replacement.Credentials!.AccessToken);
        Assert.IsNotNull(authenticated);
        Assert.AreEqual("Replacement PC", authenticated.DeviceLabel);
        Assert.AreNotEqual(first.Credentials.SessionId, replacement.Credentials.SessionId);
    }

    [TestMethod]
    public async Task Refresh_rotates_both_credentials_and_replay_fails()
    {
        await using var context = await SessionTestContext.CreateAsync();
        var issued = await context.IssueAsync();
        var activated = await context.Service.ExchangeActivationCodeAsync(new(
            issued.ActivationCode!, null, Guid.NewGuid()));
        var old = activated.Credentials!;

        var refreshed = await context.Service.RefreshAsync(new(old.RefreshCredential, Guid.NewGuid()));
        var replay = await context.Service.RefreshAsync(new(old.RefreshCredential, Guid.NewGuid()));

        Assert.AreEqual(SessionMutationStatus.Succeeded, refreshed.Status);
        Assert.AreNotEqual(old.AccessToken, refreshed.Credentials!.AccessToken);
        Assert.AreNotEqual(old.RefreshCredential, refreshed.Credentials.RefreshCredential);
        Assert.IsNull(await context.Service.AuthenticateAsync(old.AccessToken));
        Assert.IsNotNull(await context.Service.AuthenticateAsync(refreshed.Credentials.AccessToken));
        Assert.AreEqual(SessionMutationStatus.SessionInvalidOrExpired, replay.Status);
    }

    [TestMethod]
    public async Task Expired_code_and_access_token_fail_closed_using_server_clock()
    {
        await using var context = await SessionTestContext.CreateAsync();
        var shortCode = await context.Service.IssueActivationCodeAsync(new(
            SessionTestContext.Account, SessionTestContext.Operator, TimeSpan.FromMinutes(1)));
        context.Clock.UtcNow = context.Clock.UtcNow.AddMinutes(2);
        var expired = await context.Service.ExchangeActivationCodeAsync(new(
            shortCode.ActivationCode!, null, Guid.NewGuid()));
        Assert.AreEqual(SessionMutationStatus.CodeExpired, expired.Status);

        var issued = await context.IssueAsync();
        var activated = await context.Service.ExchangeActivationCodeAsync(new(
            issued.ActivationCode!, null, Guid.NewGuid()));
        context.Clock.UtcNow = activated.Credentials!.AccessTokenExpiresAt;
        Assert.IsNull(await context.Service.AuthenticateAsync(activated.Credentials.AccessToken));
    }

    [TestMethod]
    public async Task Database_contains_only_hashes_not_raw_codes_or_credentials()
    {
        await using var context = await SessionTestContext.CreateAsync();
        var issued = await context.IssueAsync();
        var activated = await context.Service.ExchangeActivationCodeAsync(new(
            issued.ActivationCode!, null, Guid.NewGuid()));

        await using var connection = context.Options.CreateConnection();
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT ac.code_digest, s.access_token_digest, s.refresh_token_digest
            FROM activation_codes ac CROSS JOIN sessions s LIMIT 1;
            """;
        await using var reader = await command.ExecuteReaderAsync();
        Assert.IsTrue(await reader.ReadAsync());
        Assert.AreNotEqual(issued.ActivationCode, reader.GetString(0));
        Assert.AreNotEqual(activated.Credentials!.AccessToken, reader.GetString(1));
        Assert.AreNotEqual(activated.Credentials.RefreshCredential, reader.GetString(2));
        Assert.AreEqual(64, reader.GetString(0).Length);
        Assert.AreEqual(64, reader.GetString(1).Length);
        Assert.AreEqual(64, reader.GetString(2).Length);
    }

    private sealed class MutableClock(DateTimeOffset utcNow) : IServerClock
    {
        public DateTimeOffset UtcNow { get; set; } = utcNow;
    }

    private sealed class SessionTestContext : IAsyncDisposable
    {
        public const string Account = "account";
        public const string Operator = "operator";
        private readonly string _directory;

        private SessionTestContext(
            string directory,
            SqliteKmsOptions options,
            MutableClock clock,
            SqliteAccountSessionService service)
        {
            _directory = directory;
            Options = options;
            Clock = clock;
            Service = service;
        }

        public SqliteKmsOptions Options { get; }
        public MutableClock Clock { get; }
        public SqliteAccountSessionService Service { get; }

        public static async Task<SessionTestContext> CreateAsync()
        {
            var directory = Path.Combine(Path.GetTempPath(), "AegisKmsSessionTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var options = TestDatabase.Create(Path.Combine(directory, "kms.db"));
            await new SqliteKmsSchema(options).InitializeAsync();
            var clock = new MutableClock(new DateTimeOffset(2026, 7, 19, 12, 0, 0, TimeSpan.Zero));
            var revisionStore = new FileMonotonicSecurityRevisionStore(Path.Combine(directory, "security.revision"));
            var service = new SqliteAccountSessionService(options, clock, revisionStore);
            Assert.AreEqual(SessionMutationStatus.Succeeded, await service.ProvisionAccountAsync(Account));
            return new(directory, options, clock, service);
        }

        public Task<IssueActivationCodeResult> IssueAsync() =>
            Service.IssueActivationCodeAsync(new(Account, Operator, TimeSpan.FromMinutes(15)));

        public ValueTask DisposeAsync()
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(_directory))
            {
                Directory.Delete(_directory, recursive: true);
            }

            return ValueTask.CompletedTask;
        }
    }
}
