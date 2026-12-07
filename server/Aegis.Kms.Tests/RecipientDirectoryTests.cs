using System.Security.Cryptography;
using Aegis.Kms.Application.Keys;
using Aegis.Kms.Infrastructure.Keys;
using Aegis.Kms.Infrastructure.Persistence;
using Aegis.Kms.Infrastructure.Sessions;
using Microsoft.Data.Sqlite;

namespace Aegis.Kms.Tests;
[TestClass]
public sealed class RecipientDirectoryTests
{
    [TestMethod]
    public async Task DirectoryRequiresProvisionedIdentityAndRejectsSilentKeyReplacement()
    {
        var root = Path.Combine(Path.GetTempPath(), "AegisDirectoryTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var options = TestDatabase.Create(Path.Combine(root, "kms.db"));
            await new SqliteKmsSchema(options).InitializeAsync();
            var sessions = new SqliteAccountSessionService(options, new SystemServerClock(), new FileMonotonicSecurityRevisionStore(Path.Combine(root, "revision")));
            var directory = new SqliteRecipientDirectory(options);
            using var key = RSA.Create(2048); using var other = RSA.Create(2048);
            string Fingerprint(RSA rsa) => Convert.ToBase64String(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())).TrimEnd('=').Replace('+','-').Replace('/','_');
            string Public(RSA rsa) => Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
            const string account = "@recipient:aegis.localhost";
            Assert.AreEqual(RecipientEnrollmentStatus.AccountUnavailable, await directory.EnrollAsync(account, Fingerprint(key), SqliteRecipientDirectory.Algorithm, Public(key)));
            await sessions.ProvisionAccountAsync(account);
            Assert.AreEqual(RecipientEnrollmentStatus.InvalidKey, await directory.EnrollAsync(account, "wrong-fingerprint", SqliteRecipientDirectory.Algorithm, Public(key)));
            Assert.AreEqual(RecipientEnrollmentStatus.Succeeded, await directory.EnrollAsync(account, Fingerprint(key), SqliteRecipientDirectory.Algorithm, Public(key)));
            Assert.AreEqual(RecipientEnrollmentStatus.Succeeded, await directory.EnrollAsync(account, Fingerprint(key), SqliteRecipientDirectory.Algorithm, Public(key)));
            Assert.AreEqual(RecipientEnrollmentStatus.KeyReplacementDenied, await directory.EnrollAsync(account, Fingerprint(other), SqliteRecipientDirectory.Algorithm, Public(other)));
            var found = await directory.FindAsync(account);
            Assert.IsNotNull(found); Assert.AreEqual(account, found.MatrixUserId); Assert.AreEqual(Fingerprint(key), found.KeyId);
            await sessions.ProvisionAccountAsync("@other:aegis.localhost");
            Assert.AreEqual(RecipientEnrollmentStatus.InvalidKey, await directory.EnrollAsync("@other:aegis.localhost", Fingerprint(key), SqliteRecipientDirectory.Algorithm, Public(key)));
            Assert.IsNull(await directory.FindAsync("@other:aegis.localhost"));
        }
        finally { SqliteConnection.ClearAllPools(); Directory.Delete(root, true); }
    }
}
