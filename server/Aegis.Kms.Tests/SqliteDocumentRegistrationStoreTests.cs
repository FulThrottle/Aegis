using Aegis.Kms.Application.Policies;
using Aegis.Kms.Application.Registrations;
using Aegis.Kms.Infrastructure.Persistence;
using Microsoft.Data.Sqlite;

namespace Aegis.Kms.Tests;

[TestClass]
public sealed class SqliteDocumentRegistrationStoreTests
{
    private const string Digest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    [TestMethod]
    public async Task BeginCompleteAndDelivery_AreIdempotentAndCreateOneGrant()
    {
        await using var context = await Context.CreateAsync();
        var operation = Guid.NewGuid();
        var beginCommand = new BeginRegistrationCommand("sender", "recipient", context.Clock.UtcNow.AddHours(1),
            true, operation, new string('A', 64), "development-v1", "RSA-OAEP-256", "public-key");

        var first = await context.Store.BeginAsync(beginCommand);
        var repeated = await context.Store.BeginAsync(beginCommand);

        Assert.AreEqual(RegistrationStatus.Succeeded, first.Status);
        Assert.AreEqual(first.Context, repeated.Context);
        var data = first.Context!;
        var complete = new CompleteRegistrationCommand("sender", data.RegistrationId, data.DocumentId,
            data.GrantReference, data.WrappingKeyId, data.WrappingAlgorithm, [1, 2, 3], Digest, Digest,
            data.PolicyDigest, operation, new string('B', 64));
        Assert.AreEqual(RegistrationStatus.Succeeded, (await context.Store.CompleteAsync(complete)).Status);
        Assert.AreEqual(RegistrationStatus.AlreadyCompleted, (await context.Store.CompleteAsync(complete)).Status);
        Assert.IsNotNull(await context.Store.ReadWrappedKeyAsync(data.DocumentId));

        var delivery = new UpdateDeliveryCommand("sender", data.DocumentId, data.GrantReference, operation, new string('C', 64),
            true, "opaque-receipt");
        Assert.AreEqual(PolicyMutationStatus.Succeeded, (await context.Store.UpdateDeliveryAsync(delivery)).Status);
        Assert.AreEqual(PolicyMutationStatus.AlreadyCompleted, (await context.Store.UpdateDeliveryAsync(delivery)).Status);
        Assert.AreEqual(1L, await context.CountAsync("document_registrations"));
        Assert.AreEqual(1L, await context.CountByDocumentAsync("grants", data.DocumentId));
    }

    private sealed class Context : IAsyncDisposable
    {
        private readonly string _directory;
        private readonly SqliteKmsOptions _options;
        private Context(string directory, SqliteKmsOptions options, TestClock clock, SqliteDocumentPolicyStore store)
        { _directory = directory; _options = options; Clock = clock; Store = store; }
        public TestClock Clock { get; }
        public SqliteDocumentPolicyStore Store { get; }

        public static async Task<Context> CreateAsync()
        {
            var directory = Path.Combine(Path.GetTempPath(), "AegisKmsRegistrationTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var options = TestDatabase.Create(Path.Combine(directory, "kms.db"));
            await new SqliteKmsSchema(options).InitializeAsync();
            var clock = new TestClock(new DateTimeOffset(2026, 7, 19, 12, 0, 0, TimeSpan.Zero));
            await new SqliteKmsDevelopmentFixture(options).SeedDocumentAsync("sender", "recipient", "session",
                "existing-document", "existing-grant", clock.UtcNow.AddHours(2), clock.UtcNow.AddHours(1), false);
            var store = new SqliteDocumentPolicyStore(options, clock,
                new FileMonotonicSecurityRevisionStore(Path.Combine(directory, "security.revision")));
            return new(directory, options, clock, store);
        }

        public async Task<long> CountAsync(string table)
        {
            await using var connection = _options.CreateConnection(); await connection.OpenAsync();
            await using var command = connection.CreateCommand(); command.CommandText = $"SELECT COUNT(*) FROM {table};";
            return Convert.ToInt64(await command.ExecuteScalarAsync());
        }
        public async Task<long> CountByDocumentAsync(string table, string document)
        {
            await using var connection = _options.CreateConnection(); await connection.OpenAsync();
            await using var command = connection.CreateCommand(); command.CommandText = $"SELECT COUNT(*) FROM {table} WHERE document_id=@document;";
            command.Parameters.AddWithValue("@document", document); return Convert.ToInt64(await command.ExecuteScalarAsync());
        }
        public ValueTask DisposeAsync() { SqliteConnection.ClearAllPools(); Directory.Delete(_directory, true); return ValueTask.CompletedTask; }
    }

    public sealed class TestClock(DateTimeOffset utcNow) : IServerClock { public DateTimeOffset UtcNow { get; } = utcNow; }
}
