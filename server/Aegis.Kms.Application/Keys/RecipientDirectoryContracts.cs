namespace Aegis.Kms.Application.Keys;

public sealed record RecipientPublicKey(string AccountId, string MatrixUserId, string KeyId, string Algorithm, string PublicKey);
public enum RecipientEnrollmentStatus { Succeeded, AccountUnavailable, InvalidKey, KeyReplacementDenied }
public interface IRecipientDirectory
{
    Task<RecipientEnrollmentStatus> EnrollAsync(string accountId, string keyId, string algorithm, string publicKey,
        CancellationToken cancellationToken = default);
    Task<RecipientPublicKey?> FindAsync(string recipientId, CancellationToken cancellationToken = default);
}
