using System.Data.Common;
using System.Data;
using Aegis.Kms.Application.Abstractions;
using Aegis.Kms.Application.Keys;
using Aegis.Kms.Application.Policies;
using Aegis.Kms.Application.Registrations;
using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text;

namespace Aegis.Kms.Infrastructure.Persistence;

public sealed class SqliteDocumentPolicyStore(
    SqliteKmsOptions options,
    IServerClock clock,
    IMonotonicSecurityRevisionStore revisionStore) : IDocumentPolicyStore, IDocumentRegistrationStore, IKmsStateStore, IWrappedDocumentKeyStore
{
    private static readonly TimeSpan ReleaseLifetime = TimeSpan.FromMinutes(2);

    public async Task<PolicyAuthorizationResult> AuthorizeAsync(
        AuthorizeDocumentRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(request.AccountId);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.SessionId);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.DocumentId);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.GrantReference);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.RequestDigest);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.PackageDigest);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.PolicyDigest);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.RegistrationContextDigest);
        if (request.OperationId == Guid.Empty || !IsSha256Hex(request.RequestDigest) ||
            !IsSha256Base64Url(request.PackageDigest) || !IsSha256Base64Url(request.PolicyDigest) ||
            !IsSha256Base64Url(request.RegistrationContextDigest))
        {
            return new(PolicyAuthorizationStatus.InvalidRequest);
        }

        try
        {
            await using var connection = await OpenAsync(cancellationToken);
            using var transaction = await connection.BeginSecurityTransactionAsync();
            var securityRevision = await ValidateSecurityRevisionAsync(connection, transaction, cancellationToken);

            var prior = await ReadIdempotencyAsync(
                connection, transaction, request.AccountId, "AuthorizeOpen", request.OperationId, cancellationToken);
            if (prior is not null)
            {
                if (!StringComparer.Ordinal.Equals(prior.RequestDigest, request.RequestDigest))
                {
                    return new(PolicyAuthorizationStatus.IdempotencyConflict);
                }

                var status = Enum.Parse<PolicyAuthorizationStatus>(prior.ResultStatus, ignoreCase: false);
                if (status == PolicyAuthorizationStatus.Authorized && prior.ResultReference is not null)
                {
                    var retryState = await ReadReleaseRetryStateAsync(
                        connection, transaction, prior.ResultReference, request, clock.UtcNow, cancellationToken);
                    if (retryState is null || retryState.State == "Revoked")
                    {
                        return new(PolicyAuthorizationStatus.Revoked);
                    }

                    if (retryState.State != "Authorized" || clock.UtcNow >= retryState.ExpiresAt)
                    {
                        return new(PolicyAuthorizationStatus.Expired);
                    }

                    return new(PolicyAuthorizationStatus.RetrySameOperation, prior.ResultReference, retryState.ExpiresAt);
                }

                return new(status, prior.ResultReference, prior.ResultExpiresAt);
            }

            var now = clock.UtcNow;
            var state = await ReadAuthorizationStateAsync(connection, transaction, request, cancellationToken);
            PolicyAuthorizationResult result;

            if (state is null || state.AccountState != "Active" || state.SessionAccountId != request.AccountId ||
                state.SessionState != "Active" || now >= state.SessionExpiresAt)
            {
                result = new(PolicyAuthorizationStatus.SessionInvalid);
            }
            else if (state.RecipientAccountId != request.AccountId ||
                state.DocumentId != request.DocumentId || state.GrantReference != request.GrantReference ||
                !StringComparer.Ordinal.Equals(state.PackageDigest, request.PackageDigest) ||
                !StringComparer.Ordinal.Equals(state.PolicyDigest, request.PolicyDigest) ||
                !StringComparer.Ordinal.Equals(state.RegistrationContextDigest, request.RegistrationContextDigest))
            {
                result = new(PolicyAuthorizationStatus.DocumentUnavailable);
            }
            else if (state.DocumentState == "Revoked" || state.GrantState == "Revoked")
            {
                result = new(PolicyAuthorizationStatus.Revoked);
            }
            else if (now >= state.DocumentExpiresAt || state.DocumentState == "Expired" || state.GrantState == "Expired")
            {
                await MarkExpiredAsync(connection, transaction, request.DocumentId, request.GrantReference, cancellationToken);
                result = new(PolicyAuthorizationStatus.Expired);
            }
            else if (state.GrantState == "Redeemed" && state.OneOpen)
            {
                result = new(PolicyAuthorizationStatus.AlreadyRedeemed);
            }
            else if (state.GrantState != "Available" || state.DocumentState != "Available")
            {
                result = new(PolicyAuthorizationStatus.DocumentUnavailable);
            }
            else
            {
                var releaseSessionId = Guid.NewGuid().ToString("N");
                var releaseExpiresAt = Min(now.Add(ReleaseLifetime), state.DocumentExpiresAt);
                await InsertReleaseSessionAsync(
                    connection, transaction, request, releaseSessionId, releaseExpiresAt, state.OneOpen, cancellationToken);

                if (state.OneOpen)
                {
                    await using var redeem = connection.CreateCommand();
                    redeem.Transaction = transaction;
                    redeem.CommandText = """
                        UPDATE grants
                        SET state = 'Redeemed', redemption_count = redemption_count + 1, version = version + 1
                        WHERE grant_reference = @grant AND state = 'Available';
                        """;
                    redeem.Parameters.AddWithValue("@grant", request.GrantReference);
                    if (await redeem.ExecuteNonQueryAsync(cancellationToken) != 1)
                    {
                        throw new InvalidOperationException("Grant state changed inside the authorization transaction.");
                    }
                }

                result = new(PolicyAuthorizationStatus.Authorized, releaseSessionId, releaseExpiresAt);
            }

            await SaveIdempotencyAsync(
                connection, transaction, request.AccountId, "AuthorizeOpen", request.OperationId,
                request.RequestDigest, result.Status.ToString(), result.ReleaseSessionId,
                result.ReleaseExpiresAt, now, cancellationToken);
            await AppendAuditAsync(
                connection, transaction, "document_access", request.AccountId, request.DocumentId,
                result.Status.ToString(), now, cancellationToken);
            await AdvanceSecurityRevisionAsync(connection, transaction, securityRevision, cancellationToken);
            transaction.Commit();
            return result;
        }
        catch (SqliteException exception) when (exception.SqliteErrorCode is 5 or 6)
        {
            return new(PolicyAuthorizationStatus.TemporarilyUnavailable);
        }
        catch (DbException)
        {
            return new(PolicyAuthorizationStatus.TemporarilyUnavailable);
        }
        catch (SecurityRevisionException)
        {
            return new(PolicyAuthorizationStatus.TemporarilyUnavailable);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return new(PolicyAuthorizationStatus.TemporarilyUnavailable);
        }
    }

    public async Task<BeginRegistrationResult> BeginAsync(BeginRegistrationCommand command, CancellationToken cancellationToken = default)
    {
        if (command.OperationId == Guid.Empty || !IsSha256Hex(command.RequestDigest) ||
            string.IsNullOrWhiteSpace(command.SenderAccountId) || string.IsNullOrWhiteSpace(command.RecipientAccountId) ||
            command.ExpiresAt <= clock.UtcNow || string.IsNullOrWhiteSpace(command.WrappingPublicKey))
            return new(RegistrationStatus.InvalidRequest);
        try
        {
            await using var connection = await OpenAsync(cancellationToken);
            using var transaction = await connection.BeginSecurityTransactionAsync();
            var revision = await ValidateSecurityRevisionAsync(connection, transaction, cancellationToken);
            await using (var prior = connection.CreateCommand())
            {
                prior.Transaction = transaction;
                prior.CommandText = """
                    SELECT begin_request_digest, registration_id, document_id, grant_reference, policy_digest,
                           registration_context_digest, wrapping_key_id, wrapping_algorithm, wrapping_public_key,
                           created_at, expires_at
                    FROM document_registrations WHERE sender_account_id=@sender AND begin_operation_id=@operation;
                    """;
                prior.Parameters.AddWithValue("@sender", command.SenderAccountId);
                prior.Parameters.AddWithValue("@operation", command.OperationId.ToString("D"));
                await using var reader = await prior.ExecuteReaderAsync(cancellationToken);
                if (await reader.ReadAsync(cancellationToken))
                {
                    if (!StringComparer.Ordinal.Equals(reader.GetString(0), command.RequestDigest))
                        return new(RegistrationStatus.IdempotencyConflict);
                    return new(RegistrationStatus.Succeeded, new RegistrationContext(
                        reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4),
                        reader.GetString(5), reader.GetString(6), reader.GetString(7), reader.GetString(8),
                        Parse(reader.GetString(9)), Parse(reader.GetString(10))));
                }
            }

            await using (var accounts = connection.CreateCommand())
            {
                accounts.Transaction = transaction;
                accounts.CommandText = "SELECT COUNT(*) FROM accounts WHERE account_id IN (@sender,@recipient) AND state='Active';";
                accounts.Parameters.AddWithValue("@sender", command.SenderAccountId);
                accounts.Parameters.AddWithValue("@recipient", command.RecipientAccountId);
                if (Convert.ToInt32(await accounts.ExecuteScalarAsync(cancellationToken)) != 2)
                    return new(RegistrationStatus.RecipientUnavailable);
            }

            var created = clock.UtcNow;
            var registration = Guid.NewGuid().ToString("N");
            var document = Guid.NewGuid().ToString("N");
            var grant = Guid.NewGuid().ToString("N");
            var policy = Digest($"Aegis.Policy.v1\n{command.RecipientAccountId}\n{command.ExpiresAt:O}\n{command.OneOpen}");
            var contextDigest = Digest($"Aegis.Registration.v1\n{registration}\n{document}\n{grant}\n{policy}\n{command.WrappingKeyId}");
            await using var insert = connection.CreateCommand();
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO document_registrations(registration_id,sender_account_id,recipient_account_id,document_id,
                    grant_reference,policy_digest,registration_context_digest,wrapping_key_id,wrapping_algorithm,
                    wrapping_public_key,one_open,created_at,expires_at,state,begin_operation_id,begin_request_digest)
                VALUES(@registration,@sender,@recipient,@document,@grant,@policy,@context,@key,@algorithm,@public,
                    @oneOpen,@created,@expires,'Pending',@operation,@digest);
                """;
            insert.Parameters.AddWithValue("@registration", registration); insert.Parameters.AddWithValue("@sender", command.SenderAccountId);
            insert.Parameters.AddWithValue("@recipient", command.RecipientAccountId); insert.Parameters.AddWithValue("@document", document);
            insert.Parameters.AddWithValue("@grant", grant); insert.Parameters.AddWithValue("@policy", policy);
            insert.Parameters.AddWithValue("@context", contextDigest); insert.Parameters.AddWithValue("@key", command.WrappingKeyId);
            insert.Parameters.AddWithValue("@algorithm", command.WrappingAlgorithm); insert.Parameters.AddWithValue("@public", command.WrappingPublicKey);
            insert.Parameters.AddWithValue("@oneOpen", command.OneOpen ? 1 : 0); insert.Parameters.AddWithValue("@created", Format(created));
            insert.Parameters.AddWithValue("@expires", Format(command.ExpiresAt)); insert.Parameters.AddWithValue("@operation", command.OperationId.ToString("D"));
            insert.Parameters.AddWithValue("@digest", command.RequestDigest);
            await insert.ExecuteNonQueryAsync(cancellationToken);
            await AdvanceSecurityRevisionAsync(connection, transaction, revision, cancellationToken);
            transaction.Commit();
            return new(RegistrationStatus.Succeeded, new RegistrationContext(registration, document, grant, policy,
                contextDigest, command.WrappingKeyId, command.WrappingAlgorithm, command.WrappingPublicKey, created, command.ExpiresAt));
        }
        catch (Exception exception) when (exception is DbException or IOException or UnauthorizedAccessException or SecurityRevisionException)
        { return new(RegistrationStatus.TemporarilyUnavailable); }
    }

    public async Task<RegistrationMutationResult> CompleteAsync(CompleteRegistrationCommand command, CancellationToken cancellationToken = default)
    {
        if (command.OperationId == Guid.Empty || !IsSha256Hex(command.RequestDigest) || command.WrappedKey.Length is < 1 or > 2048 ||
            !IsSha256Base64Url(command.PackageDigest) || !IsSha256Base64Url(command.AadDigest) || !IsSha256Base64Url(command.PolicyDigest))
            return new(RegistrationStatus.InvalidRequest);
        try
        {
            await using var connection = await OpenAsync(cancellationToken);
            using var transaction = await connection.BeginSecurityTransactionAsync();
            var revision = await ValidateSecurityRevisionAsync(connection, transaction, cancellationToken);
            await using var read = connection.CreateCommand();
            read.Transaction = transaction;
            read.CommandText = """
                SELECT recipient_account_id,policy_digest,registration_context_digest,wrapping_key_id,wrapping_algorithm,
                       one_open,expires_at,state,complete_operation_id,complete_request_digest,package_digest
                FROM document_registrations WHERE registration_id=@registration AND sender_account_id=@sender
                  AND document_id=@document AND grant_reference=@grant;
                """;
            read.Parameters.AddWithValue("@registration", command.RegistrationId); read.Parameters.AddWithValue("@sender", command.SenderAccountId);
            read.Parameters.AddWithValue("@document", command.DocumentId); read.Parameters.AddWithValue("@grant", command.GrantReference);
            await using var reader = await read.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken)) return new(RegistrationStatus.RegistrationUnavailable);
            var recipient = reader.GetString(0); var policy = reader.GetString(1); var keyId = reader.GetString(3);
            var algorithm = reader.GetString(4); var oneOpen = reader.GetInt32(5) == 1; var expires = Parse(reader.GetString(6));
            var state = reader.GetString(7); var priorOperation = reader.IsDBNull(8) ? null : reader.GetString(8);
            var priorDigest = reader.IsDBNull(9) ? null : reader.GetString(9); var priorPackage = reader.IsDBNull(10) ? null : reader.GetString(10);
            await reader.DisposeAsync();
            if (state == "Completed")
                return new(priorOperation == command.OperationId.ToString("D") && priorDigest == command.RequestDigest && priorPackage == command.PackageDigest
                    ? RegistrationStatus.AlreadyCompleted : RegistrationStatus.IdempotencyConflict);
            if (state != "Pending" || clock.UtcNow >= expires || policy != command.PolicyDigest || keyId != command.WrappingKeyId || algorithm != command.WrappingAlgorithm)
                return new(RegistrationStatus.RegistrationUnavailable);
            await using var write = connection.CreateCommand();
            write.Transaction = transaction;
            write.CommandText = """
                INSERT INTO documents(document_id,sender_account_id,package_digest,policy_digest,registration_context_digest,state,expires_at,version)
                    VALUES(@document,@sender,@package,@policy,(SELECT registration_context_digest FROM document_registrations WHERE registration_id=@registration),'ReadyForDelivery',@expires,0);
                INSERT INTO grants(grant_reference,document_id,recipient_account_id,one_open,state,redemption_count,version)
                    VALUES(@grant,@document,@recipient,@oneOpen,'PendingDelivery',0,0);
                INSERT INTO wrapped_document_keys(document_id,wrapping_key_id,wrapping_algorithm,wrapped_key)
                    VALUES(@document,@key,@algorithm,@wrapped);
                UPDATE document_registrations SET state='Completed',complete_operation_id=@operation,
                    complete_request_digest=@digest,package_digest=@package WHERE registration_id=@registration;
                """;
            foreach (var pair in new Dictionary<string,object> { ["@document"]=command.DocumentId,["@sender"]=command.SenderAccountId,
                ["@package"]=command.PackageDigest,["@policy"]=policy,["@registration"]=command.RegistrationId,["@expires"]=Format(expires),
                ["@grant"]=command.GrantReference,["@recipient"]=recipient,["@oneOpen"]=oneOpen?1:0,["@key"]=keyId,["@algorithm"]=algorithm,
                ["@wrapped"]=command.WrappedKey,["@operation"]=command.OperationId.ToString("D"),["@digest"]=command.RequestDigest })
                write.Parameters.AddWithValue(pair.Key,pair.Value);
            await write.ExecuteNonQueryAsync(cancellationToken);
            await AdvanceSecurityRevisionAsync(connection, transaction, revision, cancellationToken);
            transaction.Commit();
            return new(RegistrationStatus.Succeeded);
        }
        catch (Exception exception) when (exception is DbException or IOException or UnauthorizedAccessException or SecurityRevisionException)
        { return new(RegistrationStatus.TemporarilyUnavailable); }
    }

    public async Task<PolicyMutationResult> RevokeAsync(
        RevokeDocumentCommand command,
        CancellationToken cancellationToken = default)
    {
        return await ExecuteDocumentMutationAsync(
            command.ActorAccountId,
            command.DocumentId,
            command.OperationId,
            command.RequestDigest,
            "RevokeDocument",
            async (connection, transaction, now, token) =>
            {
                await using var owner = connection.CreateCommand();
                owner.Transaction = transaction;
                owner.CommandText = "SELECT state FROM documents WHERE document_id = @document AND sender_account_id = @actor;";
                owner.Parameters.AddWithValue("@document", command.DocumentId);
                owner.Parameters.AddWithValue("@actor", command.ActorAccountId);
                var currentState = (string?)await owner.ExecuteScalarAsync(token);
                if (currentState is null)
                {
                    return PolicyMutationStatus.NotFoundOrUnavailable;
                }

                if (currentState == "Revoked")
                {
                    return PolicyMutationStatus.AlreadyCompleted;
                }

                await ExecuteAsync(connection, transaction, """
                    UPDATE documents SET state = 'Revoked', version = version + 1 WHERE document_id = @document;
                    UPDATE grants SET state = 'Revoked', version = version + 1 WHERE document_id = @document;
                    UPDATE release_sessions SET state = 'Revoked' WHERE grant_reference IN
                        (SELECT grant_reference FROM grants WHERE document_id = @document)
                        AND state = 'Authorized';
                    """, command.DocumentId, token);
                await AppendAuditAsync(connection, transaction, "document_revoked", command.ActorAccountId,
                    command.DocumentId, NormalizeReasonCategory(command.ReasonCategory), now, token);
                await AppendOutboxAsync(connection, transaction, "document_revoked", command.DocumentId, now, token);
                return PolicyMutationStatus.Succeeded;
            },
            cancellationToken);
    }

    public async Task<PolicyMutationResult> UpdateDeliveryAsync(
        UpdateDeliveryCommand command,
        CancellationToken cancellationToken = default)
    {
        return await ExecuteDocumentMutationAsync(
            command.ActorAccountId,
            command.DocumentId,
            command.OperationId,
            command.RequestDigest,
            command.Delivered ? "ConfirmDelivery" : "ReportDeliveryFailure",
            async (connection, transaction, now, token) =>
            {
                await using var owner = connection.CreateCommand();
                owner.Transaction = transaction;
                owner.CommandText = """
                    SELECT g.state FROM documents d JOIN grants g ON g.document_id=d.document_id
                    WHERE d.document_id=@document AND d.sender_account_id=@actor AND g.grant_reference=@grant;
                    """;
                owner.Parameters.AddWithValue("@document", command.DocumentId);
                owner.Parameters.AddWithValue("@actor", command.ActorAccountId);
                owner.Parameters.AddWithValue("@grant", command.GrantReference);
                if (await owner.ExecuteScalarAsync(token) is not string state || state is "Revoked" or "Expired" or "Redeemed")
                {
                    return PolicyMutationStatus.NotFoundOrUnavailable;
                }

                var deliveryState = command.Delivered ? "Delivered" : "DeliveryFailed";
                await using var delivery = connection.CreateCommand();
                delivery.Transaction = transaction;
                delivery.CommandText = """
                    INSERT INTO delivery_records(document_id, state, reference_digest_or_category, updated_at)
                    VALUES(@document, @state, @reference, @at)
                    ON CONFLICT(document_id) DO UPDATE SET
                        state = excluded.state,
                        reference_digest_or_category = excluded.reference_digest_or_category,
                        updated_at = excluded.updated_at;
                    """;
                delivery.Parameters.AddWithValue("@document", command.DocumentId);
                delivery.Parameters.AddWithValue("@state", deliveryState);
                delivery.Parameters.AddWithValue("@reference", command.ReferenceOrFailureCategory);
                delivery.Parameters.AddWithValue("@at", Format(now));
                await delivery.ExecuteNonQueryAsync(token);

                var documentState = command.Delivered ? "Available" : "DeliveryFailed";
                var grantState = command.Delivered ? "Available" : "PendingDelivery";
                await using var transition = connection.CreateCommand();
                transition.Transaction = transaction;
                transition.CommandText = """
                    UPDATE documents SET state = @documentState, version = version + 1 WHERE document_id = @document;
                    UPDATE grants SET state = @grantState, version = version + 1 WHERE document_id = @document;
                    """;
                transition.Parameters.AddWithValue("@documentState", documentState);
                transition.Parameters.AddWithValue("@grantState", grantState);
                transition.Parameters.AddWithValue("@document", command.DocumentId);
                await transition.ExecuteNonQueryAsync(token);
                await AppendAuditAsync(connection, transaction, "delivery_updated", command.ActorAccountId,
                    command.DocumentId, deliveryState, now, token);
                return PolicyMutationStatus.Succeeded;
            },
            cancellationToken);
    }

    public async ValueTask<bool> IsReadyAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            await using var connection = await OpenAsync(cancellationToken);
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT 1 FROM schema_versions WHERE version = 1;";
            if (Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken)) != 1)
            {
                return false;
            }

            await using var revisionCommand = connection.CreateCommand();
            revisionCommand.CommandText = "SELECT revision FROM security_revision WHERE singleton_id = 1;";
            var databaseRevision = Convert.ToInt64(await revisionCommand.ExecuteScalarAsync(cancellationToken));
            var externalRevision = await revisionStore.ReadAsync(cancellationToken);
            if (externalRevision is null && databaseRevision == 0)
            {
                await revisionStore.WriteAsync(0, cancellationToken);
                return true;
            }

            return externalRevision == databaseRevision;
        }
        catch (Exception exception) when (exception is DbException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public async Task<DocumentPolicySnapshot?> ReadStatusAsync(string actorId, string documentId, CancellationToken cancellationToken = default)
    {
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT d.document_id,g.state,d.state,d.expires_at,g.one_open
            FROM documents d JOIN grants g ON g.document_id=d.document_id
            WHERE d.document_id=@document AND (d.sender_account_id=@actor OR g.recipient_account_id=@actor);
            """;
        command.Parameters.AddWithValue("@document", documentId); command.Parameters.AddWithValue("@actor", actorId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken)) return null;
        var expires = Parse(reader.GetString(3));
        return new(reader.GetString(0), clock.UtcNow >= expires ? "Expired" : reader.GetString(1),
            reader.GetString(2), expires, reader.GetInt32(4)==1);
    }

    public async Task<WrappedDocumentKey?> ReadWrappedKeyAsync(
        string documentId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(documentId);
        await using var connection = await OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT wrapping_key_id, wrapping_algorithm, wrapped_key
            FROM wrapped_document_keys WHERE document_id = @document;
            """;
        command.Parameters.AddWithValue("@document", documentId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new(reader.GetString(0), reader.GetString(1), (byte[])reader[2])
            : null;
    }

    private async Task<PolicyMutationResult> ExecuteDocumentMutationAsync(
        string actorId,
        string documentId,
        Guid operationId,
        string requestDigest,
        string operationType,
        Func<DbConnection, DbTransaction, DateTimeOffset, CancellationToken, Task<PolicyMutationStatus>> action,
        CancellationToken cancellationToken)
    {
        if (operationId == Guid.Empty || !IsSha256Hex(requestDigest))
        {
            return new(PolicyMutationStatus.InvalidRequest);
        }

        try
        {
            await using var connection = await OpenAsync(cancellationToken);
            using var transaction = await connection.BeginSecurityTransactionAsync();
            var securityRevision = await ValidateSecurityRevisionAsync(connection, transaction, cancellationToken);
            var prior = await ReadIdempotencyAsync(
                connection, transaction, actorId, operationType, operationId, cancellationToken);
            if (prior is not null)
            {
                transaction.Commit();
                if (!StringComparer.Ordinal.Equals(prior.RequestDigest, requestDigest)) return new(PolicyMutationStatus.IdempotencyConflict);
                var priorStatus = Enum.Parse<PolicyMutationStatus>(prior.ResultStatus);
                return new(priorStatus is PolicyMutationStatus.Succeeded or PolicyMutationStatus.AlreadyCompleted
                    ? PolicyMutationStatus.AlreadyCompleted : priorStatus);
            }

            var now = clock.UtcNow;
            var status = await action(connection, transaction, now, cancellationToken);
            await SaveIdempotencyAsync(connection, transaction, actorId, operationType, operationId,
                requestDigest, status.ToString(), null, null, now, cancellationToken);
            await AdvanceSecurityRevisionAsync(connection, transaction, securityRevision, cancellationToken);
            transaction.Commit();
            return new(status);
        }
        catch (SqliteException exception) when (exception.SqliteErrorCode is 5 or 6)
        {
            return new(PolicyMutationStatus.TemporarilyUnavailable);
        }
        catch (DbException)
        {
            return new(PolicyMutationStatus.TemporarilyUnavailable);
        }
        catch (SecurityRevisionException)
        {
            return new(PolicyMutationStatus.TemporarilyUnavailable);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return new(PolicyMutationStatus.TemporarilyUnavailable);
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
            throw new SecurityRevisionException();
        }

        return databaseRevision;
    }

    private async Task AdvanceSecurityRevisionAsync(
        DbConnection connection,
        DbTransaction transaction,
        long currentRevision,
        CancellationToken cancellationToken)
    {
        var nextRevision = checked(currentRevision + 1);
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            UPDATE security_revision SET revision = @next
            WHERE singleton_id = 1 AND revision = @current;
            """;
        command.Parameters.AddWithValue("@next", nextRevision);
        command.Parameters.AddWithValue("@current", currentRevision);
        if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            throw new SecurityRevisionException();
        }

        await revisionStore.WriteAsync(nextRevision, cancellationToken);
    }

    private async Task<DbConnection> OpenAsync(CancellationToken cancellationToken)
    {
        var connection = options.CreateConnection();
        await connection.OpenAsync(cancellationToken);
        return connection;
    }

    private static async Task<AuthorizationState?> ReadAuthorizationStateAsync(
        DbConnection connection,
        DbTransaction transaction,
        AuthorizeDocumentRequest request,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT a.state, s.account_id, s.state, s.expires_at,
                   d.document_id, d.state, d.expires_at, d.package_digest, d.policy_digest,
                   d.registration_context_digest,
                   g.grant_reference, g.recipient_account_id, g.state, g.one_open
            FROM sessions s
            JOIN accounts a ON a.account_id = s.account_id
            LEFT JOIN documents d ON d.document_id = @document
            LEFT JOIN grants g ON g.document_id = d.document_id AND g.grant_reference = @grant
            WHERE s.session_id = @session;
            """;
        command.Parameters.AddWithValue("@document", request.DocumentId);
        command.Parameters.AddWithValue("@grant", request.GrantReference);
        command.Parameters.AddWithValue("@session", request.SessionId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken) || reader.IsDBNull(4) || reader.IsDBNull(10))
        {
            return null;
        }

        return new(
            reader.GetString(0), reader.GetString(1), reader.GetString(2), Parse(reader.GetString(3)),
            reader.GetString(4), reader.GetString(5), Parse(reader.GetString(6)),
            reader.GetString(7), reader.GetString(8), reader.GetString(9),
            reader.GetString(10), reader.GetString(11), reader.GetString(12), reader.GetInt32(13) == 1);
    }

    private static async Task InsertReleaseSessionAsync(
        DbConnection connection,
        DbTransaction transaction,
        AuthorizeDocumentRequest request,
        string releaseSessionId,
        DateTimeOffset expiresAt,
        bool oneOpen,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO release_sessions(
                release_session_id, grant_reference, account_id, session_id, operation_id,
                one_open, state, expires_at)
            VALUES(@release, @grant, @account, @session, @operation, @oneOpen, 'Authorized', @expires);
            """;
        command.Parameters.AddWithValue("@release", releaseSessionId);
        command.Parameters.AddWithValue("@grant", request.GrantReference);
        command.Parameters.AddWithValue("@account", request.AccountId);
        command.Parameters.AddWithValue("@session", request.SessionId);
        command.Parameters.AddWithValue("@operation", request.OperationId.ToString("D"));
        command.Parameters.AddWithValue("@oneOpen", oneOpen ? 1 : 0);
        command.Parameters.AddWithValue("@expires", Format(expiresAt));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task MarkExpiredAsync(
        DbConnection connection,
        DbTransaction transaction,
        string documentId,
        string grantReference,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            UPDATE documents SET state = 'Expired', version = version + 1 WHERE document_id = @document;
            UPDATE grants SET state = 'Expired', version = version + 1 WHERE grant_reference = @grant;
            """;
        command.Parameters.AddWithValue("@document", documentId);
        command.Parameters.AddWithValue("@grant", grantReference);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<IdempotencyRecord?> ReadIdempotencyAsync(
        DbConnection connection,
        DbTransaction transaction,
        string actorId,
        string operationType,
        Guid operationId,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT request_digest, result_status, result_reference, result_expires_at
            FROM idempotency_records
            WHERE actor_id = @actor AND operation_type = @type AND operation_id = @operation;
            """;
        command.Parameters.AddWithValue("@actor", actorId);
        command.Parameters.AddWithValue("@type", operationType);
        command.Parameters.AddWithValue("@operation", operationId.ToString("D"));
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new(
            reader.GetString(0),
            reader.GetString(1),
            reader.IsDBNull(2) ? null : reader.GetString(2),
            reader.IsDBNull(3) ? null : Parse(reader.GetString(3)));
    }

    private static async Task<ReleaseRetryState?> ReadReleaseRetryStateAsync(
        DbConnection connection,
        DbTransaction transaction,
        string releaseSessionId,
        AuthorizeDocumentRequest request,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT rs.state, rs.expires_at
            FROM release_sessions rs
            JOIN grants g ON g.grant_reference = rs.grant_reference
            JOIN documents d ON d.document_id=g.document_id
            JOIN sessions s ON s.session_id=rs.session_id
            JOIN accounts a ON a.account_id=rs.account_id
            WHERE s.state='Active' AND a.state='Active' AND s.expires_at > @now
              AND d.expires_at > @now AND d.state <> 'Revoked' AND g.state <> 'Revoked'
              AND rs.release_session_id = @release
              AND rs.account_id = @account
              AND rs.session_id = @session
              AND rs.operation_id = @operation
              AND g.document_id = @document;
            """;
        command.Parameters.AddWithValue("@release", releaseSessionId);
        command.Parameters.AddWithValue("@now", Format(now));
        command.Parameters.AddWithValue("@account", request.AccountId);
        command.Parameters.AddWithValue("@session", request.SessionId);
        command.Parameters.AddWithValue("@operation", request.OperationId.ToString("D"));
        command.Parameters.AddWithValue("@document", request.DocumentId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new(reader.GetString(0), Parse(reader.GetString(1)))
            : null;
    }

    private static async Task SaveIdempotencyAsync(
        DbConnection connection,
        DbTransaction transaction,
        string actorId,
        string operationType,
        Guid operationId,
        string requestDigest,
        string status,
        string? resultReference,
        DateTimeOffset? resultExpiresAt,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO idempotency_records(
                actor_id, operation_type, operation_id, request_digest, result_status,
                result_reference, result_expires_at, created_at)
            VALUES(@actor, @type, @operation, @digest, @status, @reference, @expires, @created);
            """;
        command.Parameters.AddWithValue("@actor", actorId);
        command.Parameters.AddWithValue("@type", operationType);
        command.Parameters.AddWithValue("@operation", operationId.ToString("D"));
        command.Parameters.AddWithValue("@digest", requestDigest);
        command.Parameters.AddWithValue("@status", status);
        command.Parameters.AddWithValue("@reference", (object?)resultReference ?? DBNull.Value);
        command.Parameters.AddWithValue("@expires", resultExpiresAt is null ? DBNull.Value : Format(resultExpiresAt.Value));
        command.Parameters.AddWithValue("@created", Format(now));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task AppendAuditAsync(
        DbConnection connection,
        DbTransaction transaction,
        string category,
        string actorId,
        string documentId,
        string result,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO audit_events(category, actor_id, document_id, result_code, occurred_at)
            VALUES(@category, @actor, @document, @result, @at);
            """;
        command.Parameters.AddWithValue("@category", category);
        command.Parameters.AddWithValue("@actor", actorId);
        command.Parameters.AddWithValue("@document", documentId);
        command.Parameters.AddWithValue("@result", result);
        command.Parameters.AddWithValue("@at", Format(now));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task AppendOutboxAsync(
        DbConnection connection,
        DbTransaction transaction,
        string category,
        string aggregateId,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO outbox_events(category, aggregate_id, occurred_at)
            VALUES(@category, @aggregate, @at);
            """;
        command.Parameters.AddWithValue("@category", category);
        command.Parameters.AddWithValue("@aggregate", aggregateId);
        command.Parameters.AddWithValue("@at", Format(now));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task ExecuteAsync(
        DbConnection connection,
        DbTransaction transaction,
        string sql,
        string documentId,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.Parameters.AddWithValue("@document", documentId);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static DateTimeOffset Min(DateTimeOffset first, DateTimeOffset second) => first <= second ? first : second;
    private static bool IsSha256Hex(string value) =>
        value.Length == 64 && value.All(character =>
            character is >= '0' and <= '9' or >= 'A' and <= 'F' or >= 'a' and <= 'f');
    private static bool IsSha256Base64Url(string value)
    {
        if (value.Length != 43 || value.Any(character =>
            !(char.IsAsciiLetterOrDigit(character) || character is '-' or '_'))) return false;
        try { return Convert.FromBase64String(value.Replace('-', '+').Replace('_', '/') + "=").Length == 32; }
        catch (FormatException) { return false; }
    }
    private static string Digest(string value) => Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(value)))
        .TrimEnd('=').Replace('+', '-').Replace('/', '_');
    private static string NormalizeReasonCategory(string value) => value switch
    {
        "sender_request" or "administrator_action" or "security_response" => value,
        _ => "unspecified"
    };
    private static string Format(DateTimeOffset value) => value.ToUniversalTime().ToString("O");
    private static DateTimeOffset Parse(string value) => DateTimeOffset.Parse(value, null, System.Globalization.DateTimeStyles.RoundtripKind);

    private sealed record AuthorizationState(
        string AccountState,
        string SessionAccountId,
        string SessionState,
        DateTimeOffset SessionExpiresAt,
        string DocumentId,
        string DocumentState,
        DateTimeOffset DocumentExpiresAt,
        string PackageDigest,
        string PolicyDigest,
        string RegistrationContextDigest,
        string GrantReference,
        string RecipientAccountId,
        string GrantState,
        bool OneOpen);

    private sealed record IdempotencyRecord(
        string RequestDigest,
        string ResultStatus,
        string? ResultReference,
        DateTimeOffset? ResultExpiresAt);

    private sealed record ReleaseRetryState(string State, DateTimeOffset ExpiresAt);

    private sealed class SecurityRevisionException : Exception;
}
