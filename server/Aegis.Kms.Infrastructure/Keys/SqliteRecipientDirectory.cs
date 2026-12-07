using System.Data.Common;
using System.Security.Cryptography;
using Aegis.Kms.Application.Keys;
using Aegis.Kms.Infrastructure.Persistence;
using Microsoft.Data.Sqlite;

namespace Aegis.Kms.Infrastructure.Keys;

public sealed class SqliteRecipientDirectory(SqliteKmsOptions options) : IRecipientDirectory
{
    public const string Algorithm = "RSA-OAEP-256-RECIPIENT";
    public async Task<RecipientEnrollmentStatus> EnrollAsync(string accountId, string keyId, string algorithm, string publicKey,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(publicKey) || string.IsNullOrWhiteSpace(keyId) || algorithm != Algorithm || publicKey.Length > 2048) return RecipientEnrollmentStatus.InvalidKey;
        try
        {
            var bytes = Convert.FromBase64String(publicKey);
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(bytes, out var used);
            var fingerprint = Convert.ToBase64String(SHA256.HashData(bytes)).TrimEnd('=').Replace('+','-').Replace('/','_');
            if (used != bytes.Length || rsa.KeySize is < 2048 or > 4096 || keyId != fingerprint)
                return RecipientEnrollmentStatus.InvalidKey;
        }
        catch (Exception e) when (e is FormatException or CryptographicException) { return RecipientEnrollmentStatus.InvalidKey; }
        await using var connection = options.CreateConnection();
        await connection.OpenAsync(cancellationToken);
        using var transaction = await connection.BeginSecurityTransactionAsync();
        await using var account = connection.CreateCommand(); account.Transaction = transaction;
        account.CommandText = "SELECT matrix_user_id FROM accounts WHERE account_id=@account AND state='Active';";
        account.Parameters.AddWithValue("@account", accountId);
        if (await account.ExecuteScalarAsync(cancellationToken) is not string matrix || string.IsNullOrWhiteSpace(matrix))
            return RecipientEnrollmentStatus.AccountUnavailable;
        await using var existing = connection.CreateCommand(); existing.Transaction = transaction;
        existing.CommandText = "SELECT key_id FROM recipient_public_keys WHERE account_id=@account;";
        existing.Parameters.AddWithValue("@account", accountId);
        var pinned = await existing.ExecuteScalarAsync(cancellationToken) as string;
        if (pinned is not null && pinned != keyId) return RecipientEnrollmentStatus.KeyReplacementDenied;
        await using var insert = connection.CreateCommand(); insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO recipient_public_keys(account_id,key_id,algorithm,public_key)
            VALUES(@account,@key,@algorithm,@public) ON CONFLICT DO NOTHING;
            """;
        insert.Parameters.AddWithValue("@account", accountId); insert.Parameters.AddWithValue("@key", keyId);
        insert.Parameters.AddWithValue("@algorithm", algorithm); insert.Parameters.AddWithValue("@public", publicKey);
        if (await insert.ExecuteNonQueryAsync(cancellationToken) == 0 && pinned is null) return RecipientEnrollmentStatus.InvalidKey;
        transaction.Commit();
        return RecipientEnrollmentStatus.Succeeded;
    }
    public async Task<RecipientPublicKey?> FindAsync(string recipientId, CancellationToken cancellationToken = default)
    {
        await using var connection = options.CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using var query = connection.CreateCommand();
        query.CommandText = """
            SELECT a.account_id,a.matrix_user_id,k.key_id,k.algorithm,k.public_key
            FROM accounts a JOIN recipient_public_keys k ON k.account_id=a.account_id
            WHERE (a.account_id=@recipient OR a.matrix_user_id=@recipient) AND a.state='Active';
            """;
        query.Parameters.AddWithValue("@recipient", recipientId);
        await using var reader = await query.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? new(reader.GetString(0),reader.GetString(1),reader.GetString(2),reader.GetString(3),reader.GetString(4)) : null;
    }
}
