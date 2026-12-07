namespace Aegis.Application.Abstractions.SecureFiles;

public sealed record PublicRecipientKey(string AccountId, string KeyId, string Algorithm, string PublicKey);

public interface IRecipientPrivateKeyProvider
{
    Task<PublicRecipientKey> GetOrCreatePublicKeyAsync(string accountId, CancellationToken cancellationToken = default);
    Task<byte[]> UnwrapAsync(ReleaseMaterial release, SecurePackageDescriptor document,
        CancellationToken cancellationToken = default);
}

public interface IRecipientIdentityEnrollment
{
    Task<bool> EnrollAsync(CancellationToken cancellationToken = default);
}
