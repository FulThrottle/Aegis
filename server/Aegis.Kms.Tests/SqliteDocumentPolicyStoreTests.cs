using Aegis.Kms.Application.Policies;
using Aegis.Kms.Infrastructure.Persistence;
using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text;

namespace Aegis.Kms.Tests;

[TestClass]
public sealed class SqliteDocumentPolicyStoreTests
{
    [TestMethod]
    public async Task DeniedDeliveryReplayRemainsDenied()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: true);
        var command = new UpdateDeliveryCommand(TestContext.Recipient, TestContext.Document, TestContext.Grant,
            Guid.NewGuid(), Digest("denied-delivery"), true, "receipt");
        var first = await context.Store.UpdateDeliveryAsync(command);
        var retry = await context.Store.UpdateDeliveryAsync(command);
        Assert.AreNotEqual(PolicyMutationStatus.Succeeded, first.Status);
        Assert.AreEqual(first.Status, retry.Status);
        Assert.AreNotEqual(PolicyMutationStatus.AlreadyCompleted, retry.Status);
    }
    [TestMethod]
    public async Task DeliveryCannotResetRedeemedGrant()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: true);
        Assert.AreEqual(PolicyAuthorizationStatus.Authorized, (await context.Store.AuthorizeAsync(context.Request(Guid.NewGuid(), "first"))).Status);
        var update = await context.Store.UpdateDeliveryAsync(new(TestContext.Sender, TestContext.Document, TestContext.Grant,
            Guid.NewGuid(), Digest("late-delivery"), true, "receipt"));
        Assert.AreNotEqual(PolicyMutationStatus.Succeeded, update.Status);
        Assert.AreEqual("Redeemed", await context.Fixture.GetGrantStateAsync());
        Assert.AreEqual(PolicyAuthorizationStatus.AlreadyRedeemed, (await context.Store.AuthorizeAsync(context.Request(Guid.NewGuid(), "second"))).Status);
    }
    [TestMethod]
    public async Task RetryAfterRevocationDoesNotReturnRelease()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: true);
        var request = context.Request(Guid.NewGuid(), "same-operation");
        Assert.AreEqual(PolicyAuthorizationStatus.Authorized, (await context.Store.AuthorizeAsync(request)).Status);
        await context.Store.RevokeAsync(new(TestContext.Sender, TestContext.Document, Guid.NewGuid(), Digest("revoke"), "test"));
        var retry = await context.Store.AuthorizeAsync(request);
        Assert.AreNotEqual(PolicyAuthorizationStatus.Authorized, retry.Status);
        Assert.AreNotEqual(PolicyAuthorizationStatus.RetrySameOperation, retry.Status);
    }
    [TestMethod]
    public async Task Initialized_sqlite_store_is_ready()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: true);

        Assert.IsTrue(await context.Store.IsReadyAsync());
    }

    [TestMethod]
    public async Task Wrapped_key_store_returns_only_defensive_ciphertext_copies()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: true);
        var stored = new byte[] { 1, 2, 3, 4 };
        await context.Fixture.SeedWrappedKeyAsync(
            TestContext.Document, "development-v1", "RSA-OAEP-256", stored);

        var first = await context.Store.ReadWrappedKeyAsync(TestContext.Document);
        Assert.IsNotNull(first);
        var copy = first.Content;
        copy[0] = 0xFF;
        var second = await context.Store.ReadWrappedKeyAsync(TestContext.Document);

        Assert.IsNotNull(second);
        CollectionAssert.AreEqual(stored, second.Content);
    }

    [TestMethod]
    [DataRow(2)]
    [DataRow(8)]
    [DataRow(24)]
    [DataRow(100)]
    public async Task Concurrent_one_open_requests_create_exactly_one_release_session(int requestCount)
    {
        await using var context = await TestContext.CreateAsync(oneOpen: true);

        var startGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var readyGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ready = 0;
        var tasks = Enumerable.Range(0, requestCount)
            .Select(index => Task.Run(async () =>
            {
                if (Interlocked.Increment(ref ready) == requestCount) readyGate.SetResult();
                await startGate.Task;
                return await context.Store.AuthorizeAsync(context.Request(Guid.NewGuid(), $"digest-{index}"));
            })).ToArray();
        await readyGate.Task;
        startGate.SetResult();
        var results = await Task.WhenAll(tasks);

        var releaseCount = await context.Fixture.CountReleaseSessionsAsync();
        Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(new
        {
            requestCount,
            releaseCount,
            statuses = results.GroupBy(result => result.Status.ToString()).ToDictionary(group => group.Key, group => group.Count()),
        }));
        Assert.AreEqual(1, results.Count(result => result.Status == PolicyAuthorizationStatus.Authorized));
        Assert.AreEqual(requestCount - 1, results.Count(result => result.Status == PolicyAuthorizationStatus.AlreadyRedeemed));
        Assert.AreEqual(1L, await context.Fixture.CountReleaseSessionsAsync());
    }

    [TestMethod]
    public async Task Same_operation_returns_same_release_and_different_digest_conflicts()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: true);
        var operationId = Guid.NewGuid();

        var first = await context.Store.AuthorizeAsync(context.Request(operationId, "same-digest"));
        var retry = await context.Store.AuthorizeAsync(context.Request(operationId, "same-digest"));
        var conflict = await context.Store.AuthorizeAsync(context.Request(operationId, "different-digest"));

        Assert.AreEqual(PolicyAuthorizationStatus.Authorized, first.Status);
        Assert.AreEqual(PolicyAuthorizationStatus.RetrySameOperation, retry.Status);
        Assert.AreEqual(first.ReleaseSessionId, retry.ReleaseSessionId);
        Assert.AreEqual(PolicyAuthorizationStatus.IdempotencyConflict, conflict.Status);
        Assert.AreEqual(1L, await context.Fixture.CountReleaseSessionsAsync());
        Assert.AreEqual(1L, await context.Fixture.CountIdempotencyRecordsAsync());
    }

    [TestMethod]
    [DataRow(-1, true)]
    [DataRow(0, false)]
    [DataRow(1, false)]
    public async Task Document_TTL_exact_boundary_uses_server_clock_and_fresh_document(int offsetMilliseconds, bool allowed)
    {
        await using var context = await TestContext.CreateAsync(oneOpen: true);
        // Fixture grants expire exactly one hour after its initial server clock.
        context.Clock.UtcNow = context.Clock.UtcNow.AddHours(1).AddMilliseconds(offsetMilliseconds);
        var result = await context.Store.AuthorizeAsync(context.Request(Guid.NewGuid(), "ttl-boundary"));
        Assert.AreEqual(allowed ? PolicyAuthorizationStatus.Authorized : PolicyAuthorizationStatus.Expired, result.Status);
        Assert.AreEqual(allowed ? 1L : 0L, await context.Fixture.CountReleaseSessionsAsync());
    }
    [TestMethod]
    public async Task Server_clock_expiry_rejects_and_does_not_create_release()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: true);
        context.Clock.UtcNow = context.Clock.UtcNow.AddHours(2);

        var result = await context.Store.AuthorizeAsync(context.Request(Guid.NewGuid(), "expired"));

        Assert.AreEqual(PolicyAuthorizationStatus.Expired, result.Status);
        Assert.AreEqual(0L, await context.Fixture.CountReleaseSessionsAsync());
    }

    [TestMethod]
    public async Task Revocation_invalidates_existing_release_and_blocks_new_authorization()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: false);
        var operationId = Guid.NewGuid();
        var authorized = await context.Store.AuthorizeAsync(context.Request(operationId, "authorize"));

        var revoked = await context.Store.RevokeAsync(new(
            TestContext.Sender, TestContext.Document, Guid.NewGuid(), Digest("revoke-digest"), "sender_request"));
        var afterRevocation = await context.Store.AuthorizeAsync(context.Request(Guid.NewGuid(), "after-revoke"));
        var sameOperationRetry = await context.Store.AuthorizeAsync(context.Request(operationId, "authorize"));

        Assert.AreEqual(PolicyAuthorizationStatus.Authorized, authorized.Status);
        Assert.AreEqual(PolicyMutationStatus.Succeeded, revoked.Status);
        Assert.AreEqual(PolicyAuthorizationStatus.Revoked, afterRevocation.Status);
        Assert.AreEqual(PolicyAuthorizationStatus.Revoked, sameOperationRetry.Status);
        Assert.AreEqual("Revoked", await context.Fixture.GetReleaseStateAsync());
    }

    [TestMethod]
    public async Task Same_operation_retry_is_rejected_after_release_session_expiry()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: false);
        var operationId = Guid.NewGuid();
        var first = await context.Store.AuthorizeAsync(context.Request(operationId, "bounded-retry"));
        context.Clock.UtcNow = context.Clock.UtcNow.AddMinutes(3);

        var retry = await context.Store.AuthorizeAsync(context.Request(operationId, "bounded-retry"));

        Assert.AreEqual(PolicyAuthorizationStatus.Authorized, first.Status);
        Assert.AreEqual(PolicyAuthorizationStatus.Expired, retry.Status);
    }

    [TestMethod]
    public async Task Replaced_session_cannot_authorize()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: false);
        await context.Fixture.ReplaceSessionAsync(
            TestContext.Recipient, TestContext.Session, "new-session", context.Clock.UtcNow.AddHours(1));

        var result = await context.Store.AuthorizeAsync(context.Request(Guid.NewGuid(), "old-session"));

        Assert.AreEqual(PolicyAuthorizationStatus.SessionInvalid, result.Status);
        Assert.AreEqual(0L, await context.Fixture.CountReleaseSessionsAsync());
    }

    [TestMethod]
    public async Task Delivery_retry_is_idempotent_and_does_not_duplicate_record()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: false, delivered: false);
        var operationId = Guid.NewGuid();
        var command = new UpdateDeliveryCommand(
            TestContext.Sender, TestContext.Document, TestContext.Grant, operationId, Digest("delivery-digest"), true, "event-reference-digest");

        var first = await context.Store.UpdateDeliveryAsync(command);
        var retry = await context.Store.UpdateDeliveryAsync(command);
        var authorization = await context.Store.AuthorizeAsync(context.Request(Guid.NewGuid(), "after-delivery"));

        Assert.AreEqual(PolicyMutationStatus.Succeeded, first.Status);
        Assert.AreEqual(PolicyMutationStatus.AlreadyCompleted, retry.Status);
        Assert.AreEqual(1L, await context.Fixture.CountDeliveryRecordsAsync());
        Assert.AreEqual(PolicyAuthorizationStatus.Authorized, authorization.Status);
    }

    [TestMethod]
    public async Task Concurrent_revocation_and_authorization_end_with_no_active_release()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: false);

        var authorizeTask = context.Store.AuthorizeAsync(context.Request(Guid.NewGuid(), "race-authorize"));
        var revokeTask = context.Store.RevokeAsync(new(
            TestContext.Sender, TestContext.Document, Guid.NewGuid(), Digest("race-revoke"), "security_response"));
        await Task.WhenAll(authorizeTask, revokeTask);
        var afterRace = await context.Store.AuthorizeAsync(context.Request(Guid.NewGuid(), "after-race"));

        Assert.AreEqual(PolicyMutationStatus.Succeeded, revokeTask.Result.Status);
        Assert.AreEqual(PolicyAuthorizationStatus.Revoked, afterRace.Status);
        var releaseState = await context.Fixture.GetReleaseStateAsync();
        if (releaseState is not null)
        {
            Assert.AreEqual("Revoked", releaseState);
        }
    }

    [TestMethod]
    public async Task Release_insert_failure_rolls_back_redemption_and_idempotency()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: true);
        await context.Fixture.InstallReleaseFailureTriggerAsync();

        var result = await context.Store.AuthorizeAsync(context.Request(Guid.NewGuid(), "failure-injection"));

        Assert.AreEqual(PolicyAuthorizationStatus.TemporarilyUnavailable, result.Status);
        Assert.AreEqual("Available", await context.Fixture.GetGrantStateAsync());
        Assert.AreEqual(0L, await context.Fixture.CountReleaseSessionsAsync());
        Assert.AreEqual(0L, await context.Fixture.CountIdempotencyRecordsAsync());
    }

    [TestMethod]
    public async Task Package_binding_mismatch_is_denied_before_release()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: true);
        var request = context.Request(Guid.NewGuid(), "binding-mismatch") with { PackageDigest = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE" };

        var result = await context.Store.AuthorizeAsync(request);

        Assert.AreEqual(PolicyAuthorizationStatus.DocumentUnavailable, result.Status);
        Assert.AreEqual(0L, await context.Fixture.CountReleaseSessionsAsync());
    }

    [TestMethod]
    public async Task Non_digest_input_is_rejected_without_persistence()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: true);
        var request = new AuthorizeDocumentRequest(
            TestContext.Recipient,
            TestContext.Session,
            TestContext.Document,
            TestContext.Grant,
            Guid.NewGuid(),
            "this-is-not-a-sha256-digest",
            SqliteKmsDevelopmentFixture.ZeroDigest,
            SqliteKmsDevelopmentFixture.ZeroDigest,
            SqliteKmsDevelopmentFixture.ZeroDigest);

        var result = await context.Store.AuthorizeAsync(request);

        Assert.AreEqual(PolicyAuthorizationStatus.InvalidRequest, result.Status);
        Assert.AreEqual(0L, await context.Fixture.CountReleaseSessionsAsync());
        Assert.AreEqual(0L, await context.Fixture.CountIdempotencyRecordsAsync());
    }

    [TestMethod]
    [TestCategory("SqliteOnly")]
    public async Task Restoring_an_older_database_fails_closed_against_external_revision()
    {
        await using var context = await TestContext.CreateAsync(oneOpen: false);
        var first = await context.Store.AuthorizeAsync(context.Request(Guid.NewGuid(), "before-backup-restore"));
        Assert.AreEqual(PolicyAuthorizationStatus.Authorized, first.Status);

        await context.RestoreInitialBackupAsync();
        var afterRestore = await context.Store.AuthorizeAsync(context.Request(Guid.NewGuid(), "after-backup-restore"));

        Assert.AreEqual(PolicyAuthorizationStatus.TemporarilyUnavailable, afterRestore.Status);
        Assert.IsFalse(await context.Store.IsReadyAsync());
    }

    private sealed class TestServerClock(DateTimeOffset utcNow) : IServerClock
    {
        public DateTimeOffset UtcNow { get; set; } = utcNow;
    }

    private sealed class TestContext : IAsyncDisposable
    {
        public const string Sender = "sender-account";
        public const string Recipient = "recipient-account";
        public const string Session = "recipient-session";
        public const string Document = "document";
        public const string Grant = "grant";

        private readonly string _directory;
        private readonly string _databasePath;
        private readonly string _backupPath;

        private TestContext(
            string directory,
            string databasePath,
            string backupPath,
            TestServerClock clock,
            SqliteDocumentPolicyStore store,
            SqliteKmsDevelopmentFixture fixture)
        {
            _directory = directory;
            _databasePath = databasePath;
            _backupPath = backupPath;
            Clock = clock;
            Store = store;
            Fixture = fixture;
        }

        public TestServerClock Clock { get; }
        public SqliteDocumentPolicyStore Store { get; }
        public SqliteKmsDevelopmentFixture Fixture { get; }

        public static async Task<TestContext> CreateAsync(bool oneOpen, bool delivered = true)
        {
            var directory = Path.Combine(Path.GetTempPath(), "AegisKmsTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var databasePath = Path.Combine(directory, "kms.db");
            var backupPath = Path.Combine(directory, "initial-backup.db");
            var options = TestDatabase.Create(databasePath);
            var clock = new TestServerClock(new DateTimeOffset(2026, 7, 18, 12, 0, 0, TimeSpan.Zero));
            await new SqliteKmsSchema(options).InitializeAsync();
            var fixture = new SqliteKmsDevelopmentFixture(options);
            await fixture.SeedDocumentAsync(
                Sender, Recipient, Session, Document, Grant,
                clock.UtcNow.AddHours(4), clock.UtcNow.AddHours(1), oneOpen, delivered);
            if (!options.IsPostgres)
            {
            await using (var source = new SqliteConnection(options.ConnectionString))
            await using (var destination = new SqliteConnection($"Data Source={backupPath}"))
            {
                await source.OpenAsync();
                await destination.OpenAsync();
                source.BackupDatabase(destination);
            }
            }
            var revisionStore = new FileMonotonicSecurityRevisionStore(Path.Combine(directory, "security.revision"));
            return new(directory, databasePath, backupPath, clock,
                new SqliteDocumentPolicyStore(options, clock, revisionStore), fixture);
        }

        public AuthorizeDocumentRequest Request(Guid operationId, string digest) =>
            new(Recipient, Session, Document, Grant, operationId, Digest(digest),
                SqliteKmsDevelopmentFixture.ZeroDigest,
                SqliteKmsDevelopmentFixture.ZeroDigest,
                SqliteKmsDevelopmentFixture.ZeroDigest);

        public Task RestoreInitialBackupAsync()
        {
            SqliteConnection.ClearAllPools();
            foreach (var suffix in new[] { string.Empty, "-shm", "-wal" })
            {
                var path = _databasePath + suffix;
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }

            File.Copy(_backupPath, _databasePath);
            return Task.CompletedTask;
        }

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

    private static string Digest(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}
