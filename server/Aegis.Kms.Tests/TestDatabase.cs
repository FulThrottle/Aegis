using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.Data.Sqlite;
using Npgsql;
using Aegis.Kms.Infrastructure.Persistence;
namespace Aegis.Kms.Tests;

// The same policy/session/device invariants run against SQLite and real PostgreSQL.
[TestClass]
public sealed class TestDatabase
{
    private static readonly ConcurrentBag<string> Schemas = new();
    private static string? Connection => Environment.GetEnvironmentVariable("AEGIS_TEST_POSTGRES_CONNECTION_FILE") is { } path ? File.ReadAllText(path).Trim() : null;
    public static SqliteKmsOptions Create(string sqlitePath)
    {
        if(Connection is not { } raw) return SqliteKmsOptions.DevelopmentFile(sqlitePath);
        var builder=new NpgsqlConnectionStringBuilder(raw);
        if(builder.Database!="aegis_tests" || builder.Host!="127.0.0.1" || builder.Port!=15432) throw new InvalidOperationException("Only the isolated Docker integration database is allowed.");
        var schema="test_"+Guid.NewGuid().ToString("N");
        using var connection=new NpgsqlConnection(builder.ConnectionString);connection.Open();
        using var command=connection.CreateCommand();command.CommandText=$"CREATE SCHEMA {schema};";command.ExecuteNonQuery();Schemas.Add(schema);
        builder.SearchPath=schema;builder.Pooling=false;
        return SqliteKmsOptions.Postgres(builder.ConnectionString);
    }
    [AssemblyCleanup]
    public static void Cleanup()
    {
        if(Connection is not { } raw) return;
        using var connection=new NpgsqlConnection(raw);connection.Open();
        while(Schemas.TryTake(out var schema))
        {using var command=connection.CreateCommand();command.CommandText=$"DROP SCHEMA {schema} CASCADE;";command.ExecuteNonQuery();}
    }
}
internal static class TestParameters
{
    public static void AddWithValue(this DbParameterCollection parameters,string name,object value)
    {DbParameter p=parameters is NpgsqlParameterCollection ? new NpgsqlParameter(name,value) : new SqliteParameter(name,value);parameters.Add(p);}
}
