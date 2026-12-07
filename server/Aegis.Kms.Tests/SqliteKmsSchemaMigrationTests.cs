using Aegis.Kms.Infrastructure.Persistence;
using Microsoft.Data.Sqlite;

namespace Aegis.Kms.Tests;

[TestClass]
[TestCategory("SqliteOnly")]
public sealed class SqliteKmsSchemaMigrationTests
{
    [TestMethod]
    public async Task Version_one_session_table_is_upgraded_without_recreation()
    {
        var directory = Path.Combine(Path.GetTempPath(), "AegisKmsMigrationTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var options = SqliteKmsOptions.DevelopmentFile(Path.Combine(directory, "kms.db"));
        try
        {
            await using (var connection = new SqliteConnection(options.ConnectionString))
            {
                await connection.OpenAsync();
                await using var command = connection.CreateCommand();
                command.CommandText = """
                    CREATE TABLE accounts(account_id TEXT PRIMARY KEY, state TEXT NOT NULL, version INTEGER NOT NULL);
                    CREATE TABLE sessions(
                        session_id TEXT PRIMARY KEY,
                        account_id TEXT NOT NULL,
                        device_label TEXT NULL,
                        state TEXT NOT NULL,
                        expires_at TEXT NOT NULL,
                        version INTEGER NOT NULL);
                    """;
                await command.ExecuteNonQueryAsync();
            }

            await new SqliteKmsSchema(options).InitializeAsync();
            await using var verified = new SqliteConnection(options.ConnectionString);
            await verified.OpenAsync();
            var columns = new List<string>();
            await using (var info = verified.CreateCommand())
            {
                info.CommandText = "PRAGMA table_info(sessions);";
                await using var reader = await info.ExecuteReaderAsync();
                while (await reader.ReadAsync())
                {
                    columns.Add(reader.GetString(1));
                }
            }

            CollectionAssert.IsSubsetOf(
                new[] { "access_token_digest", "access_expires_at", "refresh_token_digest", "refresh_expires_at", "activation_operation_id" },
                columns);
            await using var version = verified.CreateCommand();
            version.CommandText = "SELECT COUNT(*) FROM schema_versions WHERE version = 2;";
            Assert.AreEqual(1L, Convert.ToInt64(await version.ExecuteScalarAsync()));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }
}
