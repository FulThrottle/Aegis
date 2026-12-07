using System.Data.Common;
using System.Data;
using System.Security.Cryptography;
using System.Text;
using Aegis.Kms.Application.Policies;
using Aegis.Kms.Application.Sessions;
using Aegis.Kms.Infrastructure.Persistence;
using Microsoft.Data.Sqlite;

namespace Aegis.Kms.Infrastructure.Sessions;

public sealed class SqliteAccountSessionService(
    SqliteKmsOptions options,
    IServerClock clock,
    IMonotonicSecurityRevisionStore revisionStore) : IAccountSessionService
{
    private static readonly TimeSpan AccessLifetime = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan RefreshLifetime = TimeSpan.FromDays(30);

    public async Task<SessionMutationStatus> ProvisionAccountAsync(
        string accountId,
        CancellationToken cancellationToken = default)
    {
        if (!IsSafeIdentifier(accountId))
        {
            return SessionMutationStatus.InvalidRequest;
        }

        return await ExecuteMutationAsync(async (connection, transaction, now, token) =>
        {
            await using var stateCheck = connection.CreateCommand();
            stateCheck.Transaction = transaction;
            stateCheck.CommandText = "SELECT state FROM accounts WHERE account_id=@account;";
            stateCheck.Parameters.AddWithValue("@account", accountId);
            if (await stateCheck.ExecuteScalarAsync(token) is string existingState && existingState != "Active")
                return SessionMutationStatus.AccountUnavailable;
            await using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO accounts(account_id, matrix_user_id, state, version) VALUES(@account, @account, 'Active', 0)
                ON CONFLICT(account_id) DO UPDATE SET matrix_user_id = @account, state = 'Active', version = accounts.version + 1;
                INSERT INTO audit_events(category, actor_id, document_id, result_code, occurred_at)
                VALUES('account_provisioned', @account, NULL, 'Succeeded', @at);
                """;
            command.Parameters.AddWithValue("@account", accountId);
            command.Parameters.AddWithValue("@at", Format(now));
            await command.ExecuteNonQueryAsync(token);
            return SessionMutationStatus.Succeeded;
        }, cancellationToken);
    }

    public async Task<IssueActivationCodeResult> IssueActivationCodeAsync(
        IssueActivationCodeRequest request,
        CancellationToken cancellationToken = default)
    {
        if (!IsSafeIdentifier(request.AccountId) || !IsSafeIdentifier(request.IssuedBy) ||
            request.Lifetime <= TimeSpan.Zero || request.Lifetime > TimeSpan.FromDays(1))
        {
            return new(SessionMutationStatus.InvalidRequest);
        }

        var activationCode = GenerateCredential();
        var codeDigest = Digest(activationCode);
        var expiresAt = clock.UtcNow.Add(request.Lifetime);
        var status = await ExecuteMutationAsync(async (connection, transaction, now, token) =>
        {
            await using var account = connection.CreateCommand();
            account.Transaction = transaction;
            account.CommandText = "SELECT state FROM accounts WHERE account_id = @account;";
            account.Parameters.AddWithValue("@account", request.AccountId);
            if (await account.ExecuteScalarAsync(token) is not string state || state != "Active")
            {
                return SessionMutationStatus.AccountUnavailable;
            }

            await using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO activation_codes(code_digest, account_id, state, expires_at)
                VALUES(@digest, @account, 'Issued', @expires);
                INSERT INTO audit_events(category, actor_id, document_id, result_code, occurred_at)
                VALUES('activation_issued', @issuer, NULL, 'Succeeded', @at);
                """;
            command.Parameters.AddWithValue("@digest", codeDigest);
            command.Parameters.AddWithValue("@account", request.AccountId);
            command.Parameters.AddWithValue("@expires", Format(expiresAt));
            command.Parameters.AddWithValue("@issuer", request.IssuedBy);
            command.Parameters.AddWithValue("@at", Format(now));
            await command.ExecuteNonQueryAsync(token);
            return SessionMutationStatus.Succeeded;
        }, cancellationToken);

        return status == SessionMutationStatus.Succeeded
            ? new(status, activationCode, expiresAt)
            : new(status);
    }

    public async Task<SessionMutationResult> ExchangeActivationCodeAsync(
        ExchangeActivationCodeRequest request,
        CancellationToken cancellationToken = default)
    {
        if (request.OperationId == Guid.Empty || string.IsNullOrWhiteSpace(request.ActivationCode) ||
            !IsSafeDeviceLabel(request.DeviceLabel))
        {
            return new(SessionMutationStatus.InvalidRequest);
        }

        var now = clock.UtcNow;
        var sessionId = Guid.NewGuid().ToString("N");
        var accessToken = GenerateCredential();
        var refreshCredential = GenerateCredential();
        var accessExpiresAt = now.Add(AccessLifetime);
        var refreshExpiresAt = now.Add(RefreshLifetime);
        SessionCredentials? credentials = null;

        var status = await ExecuteMutationAsync(async (connection, transaction, transactionNow, token) =>
        {
            var codeDigest = Digest(request.ActivationCode);
            await using var read = connection.CreateCommand();
            read.Transaction = transaction;
            read.CommandText = """
                SELECT ac.account_id, ac.state, ac.expires_at, a.state
                FROM activation_codes ac JOIN accounts a ON a.account_id = ac.account_id
                WHERE ac.code_digest = @digest;
                """;
            read.Parameters.AddWithValue("@digest", codeDigest);
            await using var reader = await read.ExecuteReaderAsync(token);
            if (!await reader.ReadAsync(token))
            {
                return SessionMutationStatus.CodeInvalidOrConsumed;
            }

            var accountId = reader.GetString(0);
            var codeState = reader.GetString(1);
            var codeExpiresAt = Parse(reader.GetString(2));
            var accountState = reader.GetString(3);
            await reader.DisposeAsync();
            using var devicePolicy = connection.CreateCommand();
            devicePolicy.Transaction = transaction;
            devicePolicy.CommandText = "SELECT COUNT(*) FROM device_access_keys WHERE account_id=@a;";
            devicePolicy.Parameters.AddWithValue("@a", accountId);
            if (Convert.ToInt32(await devicePolicy.ExecuteScalarAsync(token)) > 0)
                return SessionMutationStatus.AccountUnavailable;
            if (accountState != "Active")
            {
                return SessionMutationStatus.AccountUnavailable;
            }

            if (codeState != "Issued")
            {
                return SessionMutationStatus.CodeInvalidOrConsumed;
            }

            if (transactionNow >= codeExpiresAt)
            {
                await SetCodeStateAsync(connection, transaction, codeDigest, "Expired", token);
                return SessionMutationStatus.CodeExpired;
            }

            await SetCodeStateAsync(connection, transaction, codeDigest, "Consumed", token);
            await using var replace = connection.CreateCommand();
            replace.Transaction = transaction;
            replace.CommandText = """
                UPDATE release_sessions SET state = 'Revoked'
                WHERE session_id IN (SELECT session_id FROM sessions WHERE account_id = @account AND state = 'Active')
                  AND state = 'Authorized';
                UPDATE sessions SET state = 'Replaced', version = version + 1
                WHERE account_id = @account AND state = 'Active';
                INSERT INTO sessions(
                    session_id, account_id, device_label, state, expires_at,
                    access_token_digest, access_expires_at, refresh_token_digest, refresh_expires_at,
                    activation_operation_id, version)
                VALUES(@session, @account, @label, 'Active', @accessExpires,
                    @accessDigest, @accessExpires, @refreshDigest, @refreshExpires, @operation, 0);
                INSERT INTO audit_events(category, actor_id, document_id, result_code, occurred_at)
                VALUES('session_activated', @account, NULL, 'Succeeded', @at);
                INSERT INTO account_activity(account_id,last_seen_at) VALUES(@account,@at)
                ON CONFLICT(account_id) DO UPDATE SET last_seen_at=@at;
                """;
            replace.Parameters.AddWithValue("@account", accountId);
            replace.Parameters.AddWithValue("@session", sessionId);
            replace.Parameters.AddWithValue("@label", (object?)NormalizeDeviceLabel(request.DeviceLabel) ?? DBNull.Value);
            replace.Parameters.AddWithValue("@accessExpires", Format(accessExpiresAt));
            replace.Parameters.AddWithValue("@accessDigest", Digest(accessToken));
            replace.Parameters.AddWithValue("@refreshDigest", Digest(refreshCredential));
            replace.Parameters.AddWithValue("@refreshExpires", Format(refreshExpiresAt));
            replace.Parameters.AddWithValue("@operation", request.OperationId.ToString("D"));
            replace.Parameters.AddWithValue("@at", Format(transactionNow));
            await replace.ExecuteNonQueryAsync(token);
            credentials = new(accountId, sessionId, accessToken, accessExpiresAt, refreshCredential, refreshExpiresAt);
            return SessionMutationStatus.Succeeded;
        }, cancellationToken);

        return new(status, status == SessionMutationStatus.Succeeded ? credentials : null);
    }

    public async Task<SessionMutationResult> RefreshAsync(
        RefreshSessionRequest request,
        CancellationToken cancellationToken = default)
    {
        if (request.OperationId == Guid.Empty || string.IsNullOrWhiteSpace(request.RefreshCredential))
        {
            return new(SessionMutationStatus.InvalidRequest);
        }

        var newAccessToken = GenerateCredential();
        var newRefreshCredential = GenerateCredential();
        SessionCredentials? credentials = null;
        var status = await ExecuteMutationAsync(async (connection, transaction, now, token) =>
        {
            await using var read = connection.CreateCommand();
            read.Transaction = transaction;
            read.CommandText = """
                SELECT s.session_id, s.account_id, s.refresh_expires_at, a.state
                FROM sessions s JOIN accounts a ON a.account_id = s.account_id
                WHERE s.refresh_token_digest = @digest AND s.state = 'Active'
                  AND (NOT EXISTS(SELECT 1 FROM device_access_keys k WHERE k.account_id=s.account_id)
                    OR EXISTS(SELECT 1 FROM device_access_sessions ds JOIN device_access_keys k ON k.key_id=ds.key_id
                      WHERE ds.session_id=s.session_id AND k.account_id=s.account_id AND k.state='Approved'));
                """;
            read.Parameters.AddWithValue("@digest", Digest(request.RefreshCredential));
            await using var reader = await read.ExecuteReaderAsync(token);
            if (!await reader.ReadAsync(token))
            {
                return SessionMutationStatus.SessionInvalidOrExpired;
            }

            var sessionId = reader.GetString(0);
            var accountId = reader.GetString(1);
            var refreshExpiresAt = Parse(reader.GetString(2));
            var accountState = reader.GetString(3);
            await reader.DisposeAsync();
            if (accountState != "Active" || now >= refreshExpiresAt)
            {
                return SessionMutationStatus.SessionInvalidOrExpired;
            }

            var accessExpiresAt = now.Add(AccessLifetime);
            var nextRefreshExpiresAt = Min(now.Add(RefreshLifetime), refreshExpiresAt);
            await using var update = connection.CreateCommand();
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE sessions SET
                    access_token_digest = @accessDigest,
                    access_expires_at = @accessExpires,
                    expires_at = @accessExpires,
                    refresh_token_digest = @refreshDigest,
                    refresh_expires_at = @refreshExpires,
                    version = version + 1
                WHERE session_id = @session AND state = 'Active';
                INSERT INTO audit_events(category, actor_id, document_id, result_code, occurred_at)
                VALUES('session_refreshed', @account, NULL, 'Succeeded', @at);
                """;
            update.Parameters.AddWithValue("@accessDigest", Digest(newAccessToken));
            update.Parameters.AddWithValue("@accessExpires", Format(accessExpiresAt));
            update.Parameters.AddWithValue("@refreshDigest", Digest(newRefreshCredential));
            update.Parameters.AddWithValue("@refreshExpires", Format(nextRefreshExpiresAt));
            update.Parameters.AddWithValue("@session", sessionId);
            update.Parameters.AddWithValue("@account", accountId);
            update.Parameters.AddWithValue("@at", Format(now));
            await update.ExecuteNonQueryAsync(token);
            credentials = new(accountId, sessionId, newAccessToken, accessExpiresAt,
                newRefreshCredential, nextRefreshExpiresAt);
            return SessionMutationStatus.Succeeded;
        }, cancellationToken);

        return new(status, status == SessionMutationStatus.Succeeded ? credentials : null);
    }

    public async Task<AuthenticatedSession?> AuthenticateAsync(
        string accessToken,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(accessToken))
        {
            return null;
        }

        try
        {
            await using var connection = await OpenAsync(cancellationToken);
            if (!await IsSecurityRevisionCurrentAsync(connection, cancellationToken))
            {
                return null;
            }

            await using var command = connection.CreateCommand();
            command.CommandText = """
                SELECT s.account_id, s.session_id, s.device_label, s.access_expires_at
                FROM sessions s JOIN accounts a ON a.account_id = s.account_id
                WHERE s.access_token_digest = @digest AND s.state = 'Active' AND a.state = 'Active'
                  AND (NOT EXISTS(SELECT 1 FROM device_access_keys k WHERE k.account_id=s.account_id)
                    OR EXISTS(SELECT 1 FROM device_access_sessions ds JOIN device_access_keys k ON k.key_id=ds.key_id
                      WHERE ds.session_id=s.session_id AND k.account_id=s.account_id AND k.state='Approved'));
                """;
            command.Parameters.AddWithValue("@digest", Digest(accessToken));
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return null;
            }

            var expiresAt = Parse(reader.GetString(3));
            if (clock.UtcNow >= expiresAt) return null;
            var session = new AuthenticatedSession(reader.GetString(0), reader.GetString(1), reader.IsDBNull(2) ? null : reader.GetString(2), expiresAt);
            await reader.DisposeAsync();
            await using var seen = connection.CreateCommand();
            seen.CommandText = "INSERT INTO account_activity(account_id,last_seen_at) VALUES(@account,@at) ON CONFLICT(account_id) DO UPDATE SET last_seen_at=@at;";
            seen.Parameters.AddWithValue("@account", session.AccountId); seen.Parameters.AddWithValue("@at", Format(clock.UtcNow));
            await seen.ExecuteNonQueryAsync(cancellationToken);
            return session;
        }
        catch (Exception exception) when (exception is DbException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private async Task<SessionMutationStatus> ExecuteMutationAsync(
        Func<DbConnection, DbTransaction, DateTimeOffset, CancellationToken, Task<SessionMutationStatus>> action,
        CancellationToken cancellationToken)
    {
        try
        {
            await using var connection = await OpenAsync(cancellationToken);
            using var transaction = await connection.BeginSecurityTransactionAsync();
            var revision = await ValidateSecurityRevisionAsync(connection, transaction, cancellationToken);
            var status = await action(connection, transaction, clock.UtcNow, cancellationToken);
            await AdvanceSecurityRevisionAsync(connection, transaction, revision, cancellationToken);
            transaction.Commit();
            return status;
        }
        catch (Exception exception) when (exception is DbException or IOException or UnauthorizedAccessException)
        {
            return SessionMutationStatus.TemporarilyUnavailable;
        }
    }

    private async Task<long> ValidateSecurityRevisionAsync(
        DbConnection connection,
        DbTransaction transaction,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT revision FROM security_revision WHERE singleton_id = 1;";
        var databaseRevision = Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken));
        var externalRevision = await revisionStore.ReadAsync(cancellationToken);
        if (externalRevision is null && databaseRevision == 0)
        {
            await revisionStore.WriteAsync(0, cancellationToken);
            return 0;
        }

        if (externalRevision != databaseRevision)
        {
            throw new IOException("Security revision mismatch.");
        }

        return databaseRevision;
    }

    private async Task AdvanceSecurityRevisionAsync(
        DbConnection connection,
        DbTransaction transaction,
        long revision,
        CancellationToken cancellationToken)
    {
        var next = checked(revision + 1);
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "UPDATE security_revision SET revision = @next WHERE singleton_id = 1 AND revision = @current;";
        command.Parameters.AddWithValue("@next", next);
        command.Parameters.AddWithValue("@current", revision);
        if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            throw new IOException("Security revision update failed.");
        }

        await revisionStore.WriteAsync(next, cancellationToken);
    }

    private async Task<bool> IsSecurityRevisionCurrentAsync(
        DbConnection connection,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT revision FROM security_revision WHERE singleton_id = 1;";
        var databaseRevision = Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken));
        return await revisionStore.ReadAsync(cancellationToken) == databaseRevision;
    }

    private async Task<DbConnection> OpenAsync(CancellationToken cancellationToken)
    {
        var connection = options.CreateConnection();
        await connection.OpenAsync(cancellationToken);
        return connection;
    }

    private static async Task SetCodeStateAsync(
        DbConnection connection,
        DbTransaction transaction,
        string digest,
        string state,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "UPDATE activation_codes SET state = @state WHERE code_digest = @digest AND state = 'Issued';";
        command.Parameters.AddWithValue("@state", state);
        command.Parameters.AddWithValue("@digest", digest);
        if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            throw new SqliteException("Activation code state conflict.", 19);
        }
    }

    private static string GenerateCredential() => Base64Url(RandomNumberGenerator.GetBytes(32));
    private static string Digest(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    private static string Base64Url(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    private static bool IsSafeIdentifier(string value) => !string.IsNullOrWhiteSpace(value) && value.Length <= 128;
    private static bool IsSafeDeviceLabel(string? value) => value is null ||
        (value.Length is > 0 and <= 64 && value.All(character => !char.IsControl(character)));
    private static string? NormalizeDeviceLabel(string? value) => value?.Trim();
    private static DateTimeOffset Min(DateTimeOffset first, DateTimeOffset second) => first <= second ? first : second;
    private static string Format(DateTimeOffset value) => value.ToUniversalTime().ToString("O");
    private static DateTimeOffset Parse(string value) => DateTimeOffset.Parse(value, null, System.Globalization.DateTimeStyles.RoundtripKind);
}
