using Aegis.Kms.Application.Policies;
using Aegis.Kms.Application.Sessions;
using Aegis.Kms.Infrastructure.Administration;
using Aegis.Kms.Infrastructure.Persistence;
using Aegis.Kms.Infrastructure.Sessions;
using Microsoft.Data.Sqlite;

namespace Aegis.Kms.Tests;
[TestClass]
public sealed class AdminAccountStoreTests
{
    [TestMethod]
    public async Task BlockRevokesAccessRefreshActivationAndReleaseAndCannotBeUndoneByProvisioning()
    {
        var root=Path.Combine(Path.GetTempPath(),"AegisAdminTests",Guid.NewGuid().ToString("N"));Directory.CreateDirectory(root);
        try
        {
            var options=TestDatabase.Create(Path.Combine(root,"kms.db"));await new SqliteKmsSchema(options).InitializeAsync();
            var clock=new SystemServerClock();var revisions=new FileMonotonicSecurityRevisionStore(Path.Combine(root,"kms.db.revision"));
            var sessions=new SqliteAccountSessionService(options,clock,revisions);var admin=new SqliteAdminAccountStore(options,clock,revisions);
            const string id="@member:aegis.localhost";
            await sessions.ProvisionAccountAsync(id);
            var issued=await sessions.IssueActivationCodeAsync(new(id,"operator",TimeSpan.FromHours(1)));
            var login=await sessions.ExchangeActivationCodeAsync(new(issued.ActivationCode!,"test",Guid.NewGuid()));
            var activated=(await admin.ReadAccountsAsync()).Single(a=>a.AccountId==id);
            Assert.AreEqual(1,activated.ActiveSessions);Assert.IsNotNull(activated.LastSeenAt,"Activation must be visible before the first authenticated API call.");
            var unused=await sessions.IssueActivationCodeAsync(new(id,"operator",TimeSpan.FromHours(1)));
            Assert.IsNotNull(await sessions.AuthenticateAsync(login.Credentials!.AccessToken));
            var fixture=new SqliteKmsDevelopmentFixture(options);
            await fixture.SeedDocumentAsync("sender",id,login.Credentials.SessionId,"document","grant",clock.UtcNow.AddHours(2),clock.UtcNow.AddHours(1),true);
            var policies=new SqliteDocumentPolicyStore(options,clock,revisions);
            var authorization=await policies.AuthorizeAsync(new(id,login.Credentials.SessionId,"document","grant",Guid.NewGuid(),new string('A',64),SqliteKmsDevelopmentFixture.ZeroDigest,SqliteKmsDevelopmentFixture.ZeroDigest,SqliteKmsDevelopmentFixture.ZeroDigest));
            Assert.IsTrue(authorization.Authorized);
            Assert.IsNotNull(await sessions.AuthenticateAsync(login.Credentials.AccessToken),"The credential must still work immediately before blocking.");
            Assert.IsTrue((await admin.SetStateAsync(id,true,"admin")).Succeeded);
            Assert.IsNull(await sessions.AuthenticateAsync(login.Credentials.AccessToken));
            Assert.AreNotEqual(SessionMutationStatus.Succeeded,(await sessions.RefreshAsync(new(login.Credentials.RefreshCredential,Guid.NewGuid()))).Status);
            Assert.AreNotEqual(SessionMutationStatus.Succeeded,(await sessions.ExchangeActivationCodeAsync(new(unused.ActivationCode!,"test",Guid.NewGuid()))).Status);
            Assert.AreEqual(SessionMutationStatus.AccountUnavailable,await sessions.ProvisionAccountAsync(id));
            await using(var connection=options.CreateConnection())
            {
                await connection.OpenAsync();using var q=connection.CreateCommand();q.CommandText="SELECT state FROM release_sessions;";
                Assert.AreEqual("Revoked",await q.ExecuteScalarAsync());
            }
            Assert.IsTrue((await admin.SetStateAsync(id,false,"admin")).Succeeded);
            Assert.IsNull(await sessions.AuthenticateAsync(login.Credentials.AccessToken),"Unblock must not restore an old KMS token.");
            var summary=(await admin.ReadAccountsAsync()).Single(a=>a.AccountId==id);
            Assert.AreEqual("Active",summary.State);Assert.AreEqual(0,summary.ActiveSessions);Assert.IsNotNull(summary.LastSeenAt);
            Assert.IsTrue((await admin.ReadEventsAsync(id)).Any(e=>e.Action=="kms_block"));
        }
        finally{SqliteConnection.ClearAllPools();Directory.Delete(root,true);}
    }
    [TestMethod]
    public async Task ReservedAccountStaysSuspendedAndDuplicateCreateCannotReactivateIt()
    {
        var root=Path.Combine(Path.GetTempPath(),"AegisAdminTests",Guid.NewGuid().ToString("N"));Directory.CreateDirectory(root);
        try
        {
            var options=TestDatabase.Create(Path.Combine(root,"kms.db"));await new SqliteKmsSchema(options).InitializeAsync();
            var store=new SqliteAdminAccountStore(options,new SystemServerClock(),new FileMonotonicSecurityRevisionStore(Path.Combine(root,"kms.db.revision")));
            Assert.IsTrue((await store.CreateSuspendedAsync("@new:aegis.localhost","admin")).Succeeded);
            Assert.IsFalse((await store.CreateSuspendedAsync("@new:aegis.localhost","admin")).Succeeded);
            var summary=(await store.ReadAccountsAsync()).Single();Assert.AreEqual("Suspended",summary.State);Assert.AreEqual("CreatePending",summary.SyncState);
        }
        finally{SqliteConnection.ClearAllPools();Directory.Delete(root,true);}
    }
}
