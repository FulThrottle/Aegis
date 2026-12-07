using Microsoft.Data.Sqlite;

namespace Aegis.Kms.Infrastructure.Persistence;

public sealed class SqliteKmsSchema(SqliteKmsOptions options)
{
    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        if (options.IsPostgres)
        {
            await using var pg = options.CreateConnection(); await pg.OpenAsync(cancellationToken);
            using var transaction = await pg.BeginSecurityTransactionAsync();
            using var pgCommand = pg.CreateCommand(); pgCommand.Transaction = transaction;
            using var resource = typeof(SqliteKmsSchema).Assembly.GetManifestResourceStream("Aegis.Kms.Infrastructure.Persistence.PostgresSchema.sql")!;
            using var reader = new StreamReader(resource); pgCommand.CommandText = await reader.ReadToEndAsync(cancellationToken);
            await pgCommand.ExecuteNonQueryAsync(cancellationToken); await transaction.CommitAsync(cancellationToken); return;
        }
        await using var connection = new SqliteConnection(options.ConnectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = SchemaSql;
        await command.ExecuteNonQueryAsync(cancellationToken);
        await EnsureSessionSchemaV2Async(connection, cancellationToken);
        await EnsureDocumentBindingsV3Async(connection, cancellationToken);
        await EnsureRecipientsV4Async(connection, cancellationToken);
        await using var admin = connection.CreateCommand();
        admin.CommandText = """
            CREATE TABLE IF NOT EXISTS account_activity(account_id TEXT PRIMARY KEY REFERENCES accounts(account_id),last_seen_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS admin_sync_state(account_id TEXT PRIMARY KEY REFERENCES accounts(account_id),sync_state TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS admin_events(id INTEGER PRIMARY KEY AUTOINCREMENT,actor_id TEXT NOT NULL,target_id TEXT NOT NULL,
                action TEXT NOT NULL,result_code TEXT NOT NULL,occurred_at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_admin_events_target ON admin_events(target_id,id);
            INSERT OR IGNORE INTO schema_versions(version,applied_at) VALUES(5,CURRENT_TIMESTAMP);
            """;
        await admin.ExecuteNonQueryAsync(cancellationToken);
        await using var devices = connection.CreateCommand();
        devices.CommandText = """
            CREATE TABLE IF NOT EXISTS device_access_keys(
                key_id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(account_id),
                public_key TEXT NOT NULL, hostname TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('Pending','Approved','Rejected','Revoked')),
                created_at TEXT NOT NULL, decided_at TEXT, decided_by TEXT);
            CREATE INDEX IF NOT EXISTS ix_device_access_account ON device_access_keys(account_id,state);
            CREATE TABLE IF NOT EXISTS device_access_challenges(
                challenge_id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(account_id),
                key_id TEXT NOT NULL, public_key TEXT NOT NULL, hostname TEXT NOT NULL, purpose TEXT NOT NULL,
                payload BLOB NOT NULL, expires_at TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('Issued','Used')));
            CREATE TABLE IF NOT EXISTS device_access_sessions(
                session_id TEXT PRIMARY KEY REFERENCES sessions(session_id), key_id TEXT NOT NULL REFERENCES device_access_keys(key_id));
            INSERT OR IGNORE INTO schema_versions(version,applied_at) VALUES(6,CURRENT_TIMESTAMP);
            """;
        await devices.ExecuteNonQueryAsync(cancellationToken);
        using var web=connection.CreateCommand();
        web.CommandText="""

CREATE TABLE IF NOT EXISTS web_auth_credentials(
 key_id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(account_id), credential_id TEXT NOT NULL UNIQUE,
 public_key TEXT NOT NULL, sign_count BIGINT NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS web_auth_challenges(
 challenge_id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(account_id), key_id TEXT NOT NULL,
 mode TEXT NOT NULL, options_json TEXT NOT NULL, expires_at TEXT NOT NULL, state TEXT NOT NULL);
INSERT OR IGNORE INTO schema_versions(version,applied_at) VALUES(7,CURRENT_TIMESTAMP);
""";
        await web.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task EnsureDocumentBindingsV3Async(SqliteConnection connection, CancellationToken cancellationToken)
    {
        var columns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await using (var info = connection.CreateCommand())
        {
            info.CommandText = "PRAGMA table_info(documents);";
            await using var reader = await info.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken)) columns.Add(reader.GetString(1));
        }

        if (!columns.Contains("registration_context_digest"))
        {
            await using var alter = connection.CreateCommand();
            alter.CommandText = "ALTER TABLE documents ADD COLUMN registration_context_digest TEXT NOT NULL DEFAULT '';";
            await alter.ExecuteNonQueryAsync(cancellationToken);
        }

        await using var finalize = connection.CreateCommand();
        finalize.CommandText = "INSERT OR IGNORE INTO schema_versions(version, applied_at) VALUES (3, CURRENT_TIMESTAMP);";
        await finalize.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task EnsureSessionSchemaV2Async(
        SqliteConnection connection,
        CancellationToken cancellationToken)
    {
        var columns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await using (var info = connection.CreateCommand())
        {
            info.CommandText = "PRAGMA table_info(sessions);";
            await using var reader = await info.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                columns.Add(reader.GetString(1));
            }
        }

        var additions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["access_token_digest"] = "TEXT NULL",
            ["access_expires_at"] = "TEXT NULL",
            ["refresh_token_digest"] = "TEXT NULL",
            ["refresh_expires_at"] = "TEXT NULL",
            ["activation_operation_id"] = "TEXT NULL"
        };

        foreach (var addition in additions.Where(addition => !columns.Contains(addition.Key)))
        {
            await using var alter = connection.CreateCommand();
            alter.CommandText = $"ALTER TABLE sessions ADD COLUMN {addition.Key} {addition.Value};";
            await alter.ExecuteNonQueryAsync(cancellationToken);
        }

        await using var finalize = connection.CreateCommand();
        finalize.CommandText = """
            CREATE UNIQUE INDEX IF NOT EXISTS ux_active_session_per_account
                ON sessions(account_id) WHERE state = 'Active';
            CREATE UNIQUE INDEX IF NOT EXISTS ux_session_access_digest
                ON sessions(access_token_digest) WHERE access_token_digest IS NOT NULL;
            CREATE UNIQUE INDEX IF NOT EXISTS ux_session_refresh_digest
                ON sessions(refresh_token_digest) WHERE refresh_token_digest IS NOT NULL;
            INSERT OR IGNORE INTO schema_versions(version, applied_at) VALUES (2, CURRENT_TIMESTAMP);
            """;
        await finalize.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task EnsureRecipientsV4Async(SqliteConnection connection, CancellationToken cancellationToken)
    {
        var columns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await using (var info = connection.CreateCommand())
        {
            info.CommandText = "PRAGMA table_info(accounts);";
            await using var reader = await info.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken)) columns.Add(reader.GetString(1));
        }
        await using var command = connection.CreateCommand();
        if (!columns.Contains("matrix_user_id"))
        {
            command.CommandText = "ALTER TABLE accounts ADD COLUMN matrix_user_id TEXT NOT NULL DEFAULT '';";
            await command.ExecuteNonQueryAsync(cancellationToken);
        }
        command.CommandText = """
            CREATE UNIQUE INDEX IF NOT EXISTS ux_account_matrix ON accounts(matrix_user_id) WHERE matrix_user_id <> '';
            CREATE TABLE IF NOT EXISTS recipient_public_keys (
                account_id TEXT PRIMARY KEY REFERENCES accounts(account_id), key_id TEXT NOT NULL UNIQUE,
                algorithm TEXT NOT NULL, public_key TEXT NOT NULL);
            INSERT OR IGNORE INTO schema_versions(version, applied_at) VALUES(4,CURRENT_TIMESTAMP);
            """;
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    internal const string SchemaSql = """
        PRAGMA foreign_keys = ON;
        PRAGMA journal_mode = WAL;

        CREATE TABLE IF NOT EXISTS schema_versions (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        );
        INSERT OR IGNORE INTO schema_versions(version, applied_at) VALUES (1, CURRENT_TIMESTAMP);

        CREATE TABLE IF NOT EXISTS security_revision (
            singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
            revision INTEGER NOT NULL CHECK(revision >= 0)
        );
        INSERT OR IGNORE INTO security_revision(singleton_id, revision) VALUES (1, 0);

        CREATE TABLE IF NOT EXISTS accounts (
            account_id TEXT PRIMARY KEY,
            state TEXT NOT NULL CHECK(state IN ('Active','Suspended','Revoked')),
            version INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES accounts(account_id),
            device_label TEXT NULL,
            state TEXT NOT NULL CHECK(state IN ('Active','Revoked','Replaced','Expired')),
            expires_at TEXT NOT NULL,
            access_token_digest TEXT NULL,
            access_expires_at TEXT NULL,
            refresh_token_digest TEXT NULL,
            refresh_expires_at TEXT NULL,
            activation_operation_id TEXT NULL,
            version INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS activation_codes (
            code_digest TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES accounts(account_id),
            state TEXT NOT NULL CHECK(state IN ('Issued','Consumed','Revoked','Expired')),
            expires_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS documents (
            document_id TEXT PRIMARY KEY,
            sender_account_id TEXT NOT NULL REFERENCES accounts(account_id),
            package_digest TEXT NOT NULL,
            policy_digest TEXT NOT NULL,
            registration_context_digest TEXT NOT NULL,
            state TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS document_registrations (
            registration_id TEXT PRIMARY KEY,
            sender_account_id TEXT NOT NULL REFERENCES accounts(account_id),
            recipient_account_id TEXT NOT NULL REFERENCES accounts(account_id),
            document_id TEXT NOT NULL UNIQUE,
            grant_reference TEXT NOT NULL UNIQUE,
            policy_digest TEXT NOT NULL,
            registration_context_digest TEXT NOT NULL,
            wrapping_key_id TEXT NOT NULL,
            wrapping_algorithm TEXT NOT NULL,
            wrapping_public_key TEXT NOT NULL,
            one_open INTEGER NOT NULL CHECK(one_open IN (0,1)),
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('Pending','Completed','Cancelled','Expired')),
            begin_operation_id TEXT NOT NULL,
            begin_request_digest TEXT NOT NULL,
            complete_operation_id TEXT NULL,
            complete_request_digest TEXT NULL,
            package_digest TEXT NULL,
            UNIQUE(sender_account_id, begin_operation_id)
        );

        CREATE TABLE IF NOT EXISTS grants (
            grant_reference TEXT PRIMARY KEY,
            document_id TEXT NOT NULL UNIQUE REFERENCES documents(document_id),
            recipient_account_id TEXT NOT NULL REFERENCES accounts(account_id),
            one_open INTEGER NOT NULL CHECK(one_open IN (0,1)),
            state TEXT NOT NULL,
            redemption_count INTEGER NOT NULL DEFAULT 0,
            version INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS wrapped_document_keys (
            document_id TEXT PRIMARY KEY REFERENCES documents(document_id),
            wrapping_key_id TEXT NOT NULL,
            wrapping_algorithm TEXT NOT NULL,
            wrapped_key BLOB NOT NULL
        );

        CREATE TABLE IF NOT EXISTS delivery_records (
            document_id TEXT PRIMARY KEY REFERENCES documents(document_id),
            state TEXT NOT NULL,
            reference_digest_or_category TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS release_sessions (
            release_session_id TEXT PRIMARY KEY,
            grant_reference TEXT NOT NULL REFERENCES grants(grant_reference),
            account_id TEXT NOT NULL REFERENCES accounts(account_id),
            session_id TEXT NOT NULL REFERENCES sessions(session_id),
            operation_id TEXT NOT NULL,
            one_open INTEGER NOT NULL CHECK(one_open IN (0,1)),
            state TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            UNIQUE(account_id, session_id, operation_id)
        );
        CREATE UNIQUE INDEX IF NOT EXISTS ux_one_open_release
            ON release_sessions(grant_reference) WHERE one_open = 1;

        CREATE TABLE IF NOT EXISTS idempotency_records (
            actor_id TEXT NOT NULL,
            operation_type TEXT NOT NULL,
            operation_id TEXT NOT NULL,
            request_digest TEXT NOT NULL,
            result_status TEXT NOT NULL,
            result_reference TEXT NULL,
            result_expires_at TEXT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY(actor_id, operation_type, operation_id)
        );

        CREATE TABLE IF NOT EXISTS audit_events (
            audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            document_id TEXT NULL,
            result_code TEXT NOT NULL,
            occurred_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS outbox_events (
            outbox_id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            aggregate_id TEXT NOT NULL,
            occurred_at TEXT NOT NULL,
            dispatched_at TEXT NULL
        );
        """;
}
