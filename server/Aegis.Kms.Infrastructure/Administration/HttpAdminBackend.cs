using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Aegis.Kms.Application.Administration;
using Aegis.Kms.Application.Sessions;
namespace Aegis.Kms.Infrastructure.Administration;

// Administrative UI talks to KMS only; no database or Synapse credential in the container.
public sealed class HttpAdminBackend(HttpClient http, string serviceToken) : IAdminAccountStore, IMatrixAdminGateway, IAccountSessionService, IDeviceAccessStore
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private async Task<T> Call<T>(string group,string method,object?[] args,CancellationToken ct)
    {
        using var request=new HttpRequestMessage(HttpMethod.Post,"/internal/admin/rpc") {Content=JsonContent.Create(new {group,method,args})};
        request.Headers.Authorization=new AuthenticationHeaderValue("Bearer",serviceToken);
        using var response=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,ct);
        response.EnsureSuccessStatusCode(); await response.Content.LoadIntoBufferAsync(1024*1024);
        return JsonSerializer.Deserialize<T>(await response.Content.ReadAsStringAsync(ct),Json)!;
    }
    async Task<AdminResult> IAdminAccountStore.CreateSuspendedAsync(string accountId, string actor, CancellationToken cancellationToken) => await Call<AdminResult>("accounts","CreateSuspendedAsync",new object?[] {accountId,actor},cancellationToken);
    async Task<AdminResult> IAdminAccountStore.SetStateAsync(string accountId, bool blocked, string actor, CancellationToken cancellationToken) => await Call<AdminResult>("accounts","SetStateAsync",new object?[] {accountId,blocked,actor},cancellationToken);
    async Task<AdminResult> IAdminAccountStore.RevokeSessionsAsync(string accountId, string actor, CancellationToken cancellationToken) => await Call<AdminResult>("accounts","RevokeSessionsAsync",new object?[] {accountId,actor},cancellationToken);
    async Task IAdminAccountStore.SetSyncStateAsync(string accountId, string state, string actor, string action, CancellationToken cancellationToken) { _ = await Call<object>("accounts","SetSyncStateAsync",new object?[] {accountId,state,actor,action},cancellationToken); }
    async Task<IReadOnlyList<AdminAccountSummary>> IAdminAccountStore.ReadAccountsAsync(CancellationToken cancellationToken) => await Call<IReadOnlyList<AdminAccountSummary>>("accounts","ReadAccountsAsync",new object?[] {},cancellationToken);
    async Task<IReadOnlyList<AdminEvent>> IAdminAccountStore.ReadEventsAsync(string? accountId, CancellationToken cancellationToken) => await Call<IReadOnlyList<AdminEvent>>("accounts","ReadEventsAsync",new object?[] {accountId},cancellationToken);
    async Task<IReadOnlyList<UserActivityEvent>> IAdminAccountStore.ReadActivityAsync(string accountId, CancellationToken cancellationToken) => await Call<IReadOnlyList<UserActivityEvent>>("accounts","ReadActivityAsync",new object?[] {accountId},cancellationToken);
    async Task IAdminAccountStore.RecordEventAsync(string actor, string target, string action, string result, CancellationToken cancellationToken) { _ = await Call<object>("accounts","RecordEventAsync",new object?[] {actor,target,action,result},cancellationToken); }
    async Task<MatrixUserPage> IMatrixAdminGateway.ListAsync(string? search, string? from, CancellationToken cancellationToken) => await Call<MatrixUserPage>("matrix","ListAsync",new object?[] {search,from},cancellationToken);
    async Task<MatrixAdminUser?> IMatrixAdminGateway.FindAsync(string userId, CancellationToken cancellationToken) => await Call<MatrixAdminUser?>("matrix","FindAsync",new object?[] {userId},cancellationToken);
    async Task<AdminResult> IMatrixAdminGateway.CreateAsync(string userId, string password, string displayName, CancellationToken cancellationToken) => await Call<AdminResult>("matrix","CreateAsync",new object?[] {userId,password,displayName},cancellationToken);
    async Task<AdminResult> IMatrixAdminGateway.SetBlockedAsync(string userId, bool blocked, CancellationToken cancellationToken) => await Call<AdminResult>("matrix","SetBlockedAsync",new object?[] {userId,blocked},cancellationToken);
    async Task<IReadOnlyList<MatrixUserDevice>> IMatrixAdminGateway.ReadDevicesAsync(string userId, CancellationToken cancellationToken) => await Call<IReadOnlyList<MatrixUserDevice>>("matrix","ReadDevicesAsync",new object?[] {userId},cancellationToken);
    async Task<AdminResult> IMatrixAdminGateway.LogoutDevicesAsync(string userId, CancellationToken cancellationToken) => await Call<AdminResult>("matrix","LogoutDevicesAsync",new object?[] {userId},cancellationToken);
    async Task<AdminResult> IMatrixAdminGateway.ResetPasswordAsync(string userId, string password, CancellationToken cancellationToken) => await Call<AdminResult>("matrix","ResetPasswordAsync",new object?[] {userId,password},cancellationToken);
    Task<SessionMutationStatus> IAccountSessionService.ProvisionAccountAsync(string accountId, CancellationToken cancellationToken) => throw new NotSupportedException("This is not an administrative operation.");
    async Task<IssueActivationCodeResult> IAccountSessionService.IssueActivationCodeAsync(IssueActivationCodeRequest request, CancellationToken cancellationToken) => await Call<IssueActivationCodeResult>("sessions","IssueActivationCodeAsync",new object?[] {request},cancellationToken);
    Task<SessionMutationResult> IAccountSessionService.ExchangeActivationCodeAsync(ExchangeActivationCodeRequest request, CancellationToken cancellationToken) => throw new NotSupportedException("This is not an administrative operation.");
    Task<SessionMutationResult> IAccountSessionService.RefreshAsync(RefreshSessionRequest request, CancellationToken cancellationToken) => throw new NotSupportedException("This is not an administrative operation.");
    Task<AuthenticatedSession?> IAccountSessionService.AuthenticateAsync(string accessToken, CancellationToken cancellationToken) => throw new NotSupportedException("This is not an administrative operation.");
    Task<DeviceAccessChallenge?> IDeviceAccessStore.BeginAsync(string verifiedAccount, string publicKey, string hostname, string purpose, CancellationToken ct) => throw new NotSupportedException("This is not an administrative operation.");
    Task<DeviceAccessCompletion> IDeviceAccessStore.CompleteAsync(string challengeId, string signature, CancellationToken ct) => throw new NotSupportedException("This is not an administrative operation.");
    Task<DeviceAccessSummary?> IDeviceAccessStore.ReadAsync(string verifiedAccount, string keyId, CancellationToken ct) => throw new NotSupportedException("This is not an administrative operation.");
    async Task<IReadOnlyList<DeviceAccessSummary>> IDeviceAccessStore.ListAsync(CancellationToken ct) => await Call<IReadOnlyList<DeviceAccessSummary>>("devices","ListAsync",new object?[] {},ct);
    async Task<bool> IDeviceAccessStore.DecideAsync(string keyId, string action, string administrator, CancellationToken ct) => await Call<bool>("devices","DecideAsync",new object?[] {keyId,action,administrator},ct);
}
