using Aegis.Kms.Application.Administration;
using Aegis.Kms.Application.Sessions;
namespace Aegis.Kms.Tests;
[TestClass]
public sealed class AdminUserManagementTests
{
    [TestMethod]
    public async Task RemoteBlockFailureLeavesKmsBlockedAndReportsPending()
    {
        var calls=new List<string>();var store=new FakeStore(calls);var matrix=new FakeMatrix(calls){FailChange=true};
        var service=new AdminUserManagement(matrix,store,new FakeSessions(),"test.local");
        var result=await service.SetBlockedAsync("@user:test.local",true,"admin");
        Assert.IsFalse(result.Succeeded);Assert.IsTrue(store.Blocked);
        Assert.AreEqual("BlockPending",store.Sync);
        Assert.IsLessThan(calls.IndexOf("matrix-block"),calls.IndexOf("kms-block"));
    }
    [TestMethod]
    public async Task FailedRemoteUnblockCannotEnableKms()
    {
        var calls=new List<string>();var store=new FakeStore(calls){Blocked=true};var matrix=new FakeMatrix(calls){FailChange=true};
        var result=await new AdminUserManagement(matrix,store,new FakeSessions(),"test.local").SetBlockedAsync("@user:test.local",false,"admin");
        Assert.IsFalse(result.Succeeded);Assert.IsTrue(store.Blocked);CollectionAssert.DoesNotContain(calls,"kms-enable");
    }
    [TestMethod]
    public async Task AdminAndForeignAccountsCannotBeChanged()
    {
        var calls=new List<string>();var matrix=new FakeMatrix(calls){IsAdmin=true};var store=new FakeStore(calls);
        var service=new AdminUserManagement(matrix,store,new FakeSessions(),"test.local");
        Assert.IsFalse((await service.SetBlockedAsync("@admin:test.local",true,"admin")).Succeeded);
        Assert.IsFalse((await service.SetBlockedAsync("@user:foreign.local",true,"admin")).Succeeded);
        CollectionAssert.DoesNotContain(calls,"kms-block");CollectionAssert.DoesNotContain(calls,"matrix-block");
    }
    [TestMethod]
    public async Task LinkingExistingAccountDoesNotChangeMatrixPasswordOrCreateMatrixUser()
    {
        var calls=new List<string>();var store=new FakeStore(calls);var matrix=new FakeMatrix(calls);
        var result=await new AdminUserManagement(matrix,store,new FakeSessions(),"test.local").LinkExistingAsync("@user:test.local","admin");
        Assert.IsTrue(result.Succeeded);Assert.IsFalse(store.Blocked);Assert.AreEqual("Aligned",store.Sync);
        CollectionAssert.DoesNotContain(calls,"matrix-create");
    }
    private sealed class FakeStore(List<string> calls):IAdminAccountStore
    {
        public bool Blocked;public string? Sync;
        public Task<AdminResult> SetStateAsync(string id,bool blocked,string actor,CancellationToken cancellationToken=default){calls.Add(blocked?"kms-block":"kms-enable");Blocked=blocked;return Task.FromResult(new AdminResult(true,"ok"));}
        public Task SetSyncStateAsync(string id,string state,string actor,string action,CancellationToken cancellationToken=default){Sync=state;return Task.CompletedTask;}
        public Task<AdminResult> CreateSuspendedAsync(string id,string actor,CancellationToken cancellationToken=default)=>Task.FromResult(new AdminResult(true,"ok"));
        public Task<AdminResult> RevokeSessionsAsync(string id,string actor,CancellationToken cancellationToken=default)=>Task.FromResult(new AdminResult(true,"ok"));
        public Task RecordEventAsync(string actor,string target,string action,string result,CancellationToken cancellationToken=default)=>Task.CompletedTask;
        public Task<IReadOnlyList<AdminAccountSummary>> ReadAccountsAsync(CancellationToken cancellationToken=default)=>Task.FromResult<IReadOnlyList<AdminAccountSummary>>([]);
        public Task<IReadOnlyList<AdminEvent>> ReadEventsAsync(string? id=null,CancellationToken cancellationToken=default)=>Task.FromResult<IReadOnlyList<AdminEvent>>([]);
        public Task<IReadOnlyList<UserActivityEvent>> ReadActivityAsync(string id,CancellationToken cancellationToken=default)=>Task.FromResult<IReadOnlyList<UserActivityEvent>>([]);
    }
    private sealed class FakeMatrix(List<string> calls):IMatrixAdminGateway
    {
        public bool FailChange;public bool IsAdmin;
        public Task<MatrixAdminUser?> FindAsync(string id,CancellationToken cancellationToken=default)=>Task.FromResult<MatrixAdminUser?>(new(id,null,IsAdmin,false,false,false,null));
        public Task<AdminResult> SetBlockedAsync(string id,bool blocked,CancellationToken cancellationToken=default){calls.Add(blocked?"matrix-block":"matrix-enable");return Task.FromResult(new AdminResult(!FailChange,"test"));}
        public Task<MatrixUserPage> ListAsync(string? search,string? from,CancellationToken cancellationToken=default)=>Task.FromResult(new MatrixUserPage([],null,0));
        public Task<AdminResult> CreateAsync(string id,string password,string displayName,CancellationToken cancellationToken=default){calls.Add("matrix-create");return Task.FromResult(new AdminResult(true,"ok"));}
        public Task<IReadOnlyList<MatrixUserDevice>> ReadDevicesAsync(string id,CancellationToken cancellationToken=default)=>Task.FromResult<IReadOnlyList<MatrixUserDevice>>([]);
        public Task<AdminResult> LogoutDevicesAsync(string id,CancellationToken cancellationToken=default)=>Task.FromResult(new AdminResult(true,"ok"));
        public Task<AdminResult> ResetPasswordAsync(string id,string password,CancellationToken cancellationToken=default)=>Task.FromResult(new AdminResult(true,"ok"));
    }
    private sealed class FakeSessions:IAccountSessionService
    {
        public Task<SessionMutationStatus> ProvisionAccountAsync(string id,CancellationToken cancellationToken=default)=>throw new NotSupportedException();
        public Task<IssueActivationCodeResult> IssueActivationCodeAsync(IssueActivationCodeRequest r,CancellationToken cancellationToken=default)=>throw new NotSupportedException();
        public Task<SessionMutationResult> ExchangeActivationCodeAsync(ExchangeActivationCodeRequest r,CancellationToken cancellationToken=default)=>throw new NotSupportedException();
        public Task<SessionMutationResult> RefreshAsync(RefreshSessionRequest r,CancellationToken cancellationToken=default)=>throw new NotSupportedException();
        public Task<AuthenticatedSession?> AuthenticateAsync(string token,CancellationToken cancellationToken=default)=>throw new NotSupportedException();
    }
}
