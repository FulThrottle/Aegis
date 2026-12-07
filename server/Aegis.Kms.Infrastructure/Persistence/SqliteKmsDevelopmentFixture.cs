using System.Data.Common;
using Microsoft.Data.Sqlite;

namespace Aegis.Kms.Infrastructure.Persistence;

public sealed class SqliteKmsDevelopmentFixture(SqliteKmsOptions options)
{
    public async Task SeedDocumentAsync(
        string senderAccountId,
        string recipientAccountId,
        string recipientSessionId,
        string documentId,
        string grantReference,
        DateTimeOffset sessionExpiresAt,
        DateTimeOffset documentExpiresAt,
        bool oneOpen,
        bool delivered = true,
        CancellationToken cancellationToken = default)
    {
        await using var connection = options.CreateConnection();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();

        await ExecuteAsync(connection, transaction, """
            INSERT INTO accounts(account_id, state, version) VALUES(@sender, 'Active', 0) ON CONFLICT(account_id) DO UPDATE SET state=excluded.state,version=excluded.version;
            INSERT INTO accounts(account_id, state, version) VALUES(@recipient, 'Active', 0) ON CONFLICT(account_id) DO UPDATE SET state=excluded.state,version=excluded.version;
            INSERT INTO sessions(session_id, account_id, device_label, state, expires_at, version) VALUES(@session, @recipient, 'development-session', 'Active', @sessionExpires, 0) ON CONFLICT(session_id) DO UPDATE SET account_id=excluded.account_id,device_label=excluded.device_label,state=excluded.state,expires_at=excluded.expires_at,version=excluded.version;
            INSERT INTO documents(
                document_id, sender_account_id, package_digest, policy_digest, registration_context_digest,
                state, expires_at, version) VALUES(@document, @sender, @packageDigest, @policyDigest, @registrationDigest,
                       @documentState, @documentExpires, 0) ON CONFLICT(document_id) DO UPDATE SET sender_account_id=excluded.sender_account_id,package_digest=excluded.package_digest,policy_digest=excluded.policy_digest,registration_context_digest=excluded.registration_context_digest,state=excluded.state,expires_at=excluded.expires_at,version=excluded.version;
            INSERT INTO grants(
                grant_reference, document_id, recipient_account_id, one_open, state, redemption_count, version) VALUES(@grant, @document, @recipient, @oneOpen, @grantState, 0, 0) ON CONFLICT(grant_reference) DO UPDATE SET document_id=excluded.document_id,recipient_account_id=excluded.recipient_account_id,one_open=excluded.one_open,state=excluded.state,redemption_count=excluded.redemption_count,version=excluded.version;
            """,
            new Dictionary<string, object?>
            {
                ["@sender"] = senderAccountId,
                ["@recipient"] = recipientAccountId,
                ["@session"] = recipientSessionId,
                ["@sessionExpires"] = Format(sessionExpiresAt),
                ["@document"] = documentId,
                ["@packageDigest"] = ZeroDigest,
                ["@policyDigest"] = ZeroDigest,
                ["@registrationDigest"] = ZeroDigest,
                ["@documentState"] = delivered ? "Available" : "ReadyForDelivery",
                ["@documentExpires"] = Format(documentExpiresAt),
                ["@grant"] = grantReference,
                ["@oneOpen"] = oneOpen ? 1 : 0,
                ["@grantState"] = delivered ? "Available" : "PendingDelivery"
            }, cancellationToken);

        transaction.Commit();
    }

    public async Task ReplaceSessionAsync(
        string accountId,
        string oldSessionId,
        string newSessionId,
        DateTimeOffset newExpiry,
        CancellationToken cancellationToken = default)
    {
        await using var connection = options.CreateConnection();
        await connection.OpenAsync(cancellationToken);
        using var transaction = connection.BeginTransaction();
        await ExecuteAsync(connection, transaction, """
            UPDATE sessions SET state = 'Replaced', version = version + 1
                WHERE session_id = @old AND account_id = @account;
            UPDATE release_sessions SET state = 'Revoked'
                WHERE session_id = @old AND state = 'Authorized';
            INSERT INTO sessions(session_id, account_id, device_label, state, expires_at, version)
                VALUES(@new, @account, 'replacement-session', 'Active', @expires, 0);
            """,
            new Dictionary<string, object?>
            {
                ["@old"] = oldSessionId,
                ["@new"] = newSessionId,
                ["@account"] = accountId,
                ["@expires"] = Format(newExpiry)
            }, cancellationToken);
        transaction.Commit();
    }

    public Task<long> CountReleaseSessionsAsync(CancellationToken cancellationToken = default) =>
        ScalarAsync("SELECT COUNT(*) FROM release_sessions;", cancellationToken);

    public Task<long> CountIdempotencyRecordsAsync(CancellationToken cancellationToken = default) =>
        ScalarAsync("SELECT COUNT(*) FROM idempotency_records;", cancellationToken);

    public Task<long> CountDeliveryRecordsAsync(CancellationToken cancellationToken = default) =>
        ScalarAsync("SELECT COUNT(*) FROM delivery_records;", cancellationToken);

    public async Task<string?> GetGrantStateAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = options.CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT state FROM grants LIMIT 1;";
        return (string?)await command.ExecuteScalarAsync(cancellationToken);
    }

    public async Task InstallReleaseFailureTriggerAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = options.CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = options.IsPostgres ? """
            CREATE FUNCTION fail_release_insert_fn() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'injected release failure'; END $$;
            CREATE TRIGGER fail_release_insert BEFORE INSERT ON release_sessions FOR EACH ROW EXECUTE FUNCTION fail_release_insert_fn();
            """ : """
            CREATE TRIGGER fail_release_insert
            BEFORE INSERT ON release_sessions
            BEGIN
                SELECT RAISE(ABORT, 'injected release failure');
            END;
            """;
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task SeedWrappedKeyAsync(
        string documentId,
        string keyId,
        string algorithm,
        byte[] wrappedKey,
        CancellationToken cancellationToken = default)
    {
        await using var connection = options.CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO wrapped_document_keys(
                document_id, wrapping_key_id, wrapping_algorithm, wrapped_key) VALUES(@document, @keyId, @algorithm, @wrappedKey) ON CONFLICT(document_id) DO UPDATE SET wrapping_key_id=excluded.wrapping_key_id,wrapping_algorithm=excluded.wrapping_algorithm,wrapped_key=excluded.wrapped_key;
            """;
        command.Parameters.AddWithValue("@document", documentId);
        command.Parameters.AddWithValue("@keyId", keyId);
        command.Parameters.AddWithValue("@algorithm", algorithm);
        command.Parameters.AddWithValue("@wrappedKey", wrappedKey);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<string?> GetReleaseStateAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = options.CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT state FROM release_sessions LIMIT 1;";
        return (string?)await command.ExecuteScalarAsync(cancellationToken);
    }

    private async Task<long> ScalarAsync(string sql, CancellationToken cancellationToken)
    {
        await using var connection = options.CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        return Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken));
    }

    private static async Task ExecuteAsync(
        DbConnection connection,
        DbTransaction transaction,
        string sql,
        IReadOnlyDictionary<string, object?> parameters,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var parameter in parameters)
        {
            command.Parameters.AddWithValue(parameter.Key, parameter.Value ?? DBNull.Value);
        }

        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static string Format(DateTimeOffset value) => value.ToUniversalTime().ToString("O");
    public const string ZeroDigest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
}
