using System.Data;
using System.Data.Common;
using Microsoft.Data.Sqlite;
using Npgsql;
namespace Aegis.Kms.Infrastructure.Persistence;

// Name retained for existing local fixtures; Provider selects the actual database.
public sealed record SqliteKmsOptions(string ConnectionString, string Provider = "Sqlite")
{
    public bool IsPostgres => Provider == "Postgres";
    public DbConnection CreateConnection() => IsPostgres ? new NpgsqlConnection(ConnectionString) : new SqliteConnection(ConnectionString);
    public static SqliteKmsOptions DevelopmentFile(string path) =>
        new($"Data Source={path};Mode=ReadWriteCreate;Cache=Shared;Foreign Keys=True;Default Timeout=10");
    public static SqliteKmsOptions Postgres(string connectionString) => new(connectionString, "Postgres");
}

internal static class RelationalCommands
{
    public static void AddWithValue(this DbParameterCollection parameters, string name, object value)
    {
        DbParameter p = parameters is NpgsqlParameterCollection ? new NpgsqlParameter(name, value) : new SqliteParameter(name, value);
        parameters.Add(p);
    }
    public static async ValueTask<DbTransaction> BeginSecurityTransactionAsync(this DbConnection connection, CancellationToken ct = default)
    {
        if (connection is SqliteConnection sqlite) return sqlite.BeginTransaction(IsolationLevel.Serializable, deferred: false);
        // Serialize security writers within this database/schema; wait asynchronously.
        var transaction = await connection.BeginTransactionAsync(IsolationLevel.ReadCommitted, ct);
        try
        {
            using var command = connection.CreateCommand(); command.Transaction = transaction;
            command.CommandText = "SELECT pg_advisory_xact_lock(hashtextextended(current_database() || ':' || current_schema(), 714030018));";
            await command.ExecuteNonQueryAsync(ct); return transaction;
        }
        catch { await transaction.DisposeAsync(); throw; }
    }
}
