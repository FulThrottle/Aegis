using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Aegis.Kms.Application.Administration;

namespace Aegis.Kms.Infrastructure.Administration;

public sealed class SynapseAdminGateway : IMatrixAdminGateway
{
    private readonly HttpClient _http;
    private readonly string _token;
    public SynapseAdminGateway(HttpClient http,string token,bool allowContainerNetwork=false)
    {
        if(http.BaseAddress is null || (http.BaseAddress.Scheme!="https" && !(http.BaseAddress.Scheme=="http" && http.BaseAddress.IsLoopback) && !(allowContainerNetwork && http.BaseAddress.AbsoluteUri=="http://synapse:8008/")))
            throw new ArgumentException("Matrix admin API requires HTTPS or loopback.");
        if(string.IsNullOrWhiteSpace(token)) throw new ArgumentException("Matrix service token is required.");
        _http=http;_token=token;
    }
    public async Task<MatrixUserPage> ListAsync(string? search,string? from,CancellationToken cancellationToken=default)
    {
        using var response=await SendAsync(HttpMethod.Get,"/_synapse/admin/v2/users?limit=100&guests=false&deactivated=true&locked=true&name="+
            Uri.EscapeDataString(search??"")+"&from="+Uri.EscapeDataString(from??"0"),null,cancellationToken);
        response.EnsureSuccessStatusCode();using var json=await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(cancellationToken),cancellationToken:cancellationToken);
        var root=json.RootElement;
        return new(root.GetProperty("users").EnumerateArray().Select(ParseUser).ToArray(),
            root.TryGetProperty("next_token",out var next)?next.ToString():null,root.GetProperty("total").GetInt32());
    }
    public async Task<MatrixAdminUser?> FindAsync(string id,CancellationToken cancellationToken=default)
    {
        using var response=await SendAsync(HttpMethod.Get,UserPath(id),null,cancellationToken);
        if(response.StatusCode==HttpStatusCode.NotFound) return null;
        response.EnsureSuccessStatusCode();using var json=await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(cancellationToken),cancellationToken:cancellationToken);
        return ParseUser(json.RootElement);
    }
    public Task<AdminResult> CreateAsync(string id,string password,string displayName,CancellationToken cancellationToken=default) => SafeMutationAsync(async () =>
    {
        using var response=await SendAsync(HttpMethod.Put,UserPath(id),new {password,displayname=displayName,admin=false,locked=false},cancellationToken);
        return response.StatusCode==HttpStatusCode.Created ? new(true,"created") : new(false,"matrix_create_failed");
    });
    public Task<AdminResult> SetBlockedAsync(string id,bool blocked,CancellationToken cancellationToken=default) => SafeMutationAsync(async () =>
    {
        // Lock the account without deactivation/erasure; existing room memberships and recipient key remain intact.
        using var locked=await SendAsync(HttpMethod.Put,UserPath(id),new {locked=blocked},cancellationToken);
        if(!locked.IsSuccessStatusCode) return new(false,"matrix_lock_failed");
        using var suspended=await SendAsync(HttpMethod.Put,"/_synapse/admin/v1/suspend/"+Uri.EscapeDataString(id),new {suspend=blocked},cancellationToken);
        return new(suspended.IsSuccessStatusCode,suspended.IsSuccessStatusCode?"matrix_updated":"matrix_suspend_failed");
    });
    public async Task<IReadOnlyList<MatrixUserDevice>> ReadDevicesAsync(string id,CancellationToken cancellationToken=default)
    {
        using var response=await SendAsync(HttpMethod.Get,"/_synapse/admin/v2/users/"+Uri.EscapeDataString(id)+"/devices",null,cancellationToken);
        response.EnsureSuccessStatusCode();using var json=await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(cancellationToken),cancellationToken:cancellationToken);
        return json.RootElement.GetProperty("devices").EnumerateArray().Take(1000).Select(d=>new MatrixUserDevice(
            d.GetProperty("device_id").GetString()!,Text(d,"display_name"),Timestamp(d,"last_seen_ts"))).ToArray();
    }
    public Task<AdminResult> LogoutDevicesAsync(string id,CancellationToken cancellationToken=default) => SafeMutationAsync(async () =>
    {
        var devices=await ReadDevicesAsync(id,cancellationToken);
        if(devices.Count==0) return new(true,"no_devices");
        using var response=await SendAsync(HttpMethod.Post,"/_synapse/admin/v2/users/"+Uri.EscapeDataString(id)+"/delete_devices",
            new {devices=devices.Select(d=>d.Id).ToArray()},cancellationToken);
        return new(response.IsSuccessStatusCode,response.IsSuccessStatusCode?"sessions_revoked":"matrix_logout_failed");
    });
    public Task<AdminResult> ResetPasswordAsync(string id,string password,CancellationToken cancellationToken=default) => SafeMutationAsync(async () =>
    {
        using var response=await SendAsync(HttpMethod.Post,"/_synapse/admin/v1/reset_password/"+Uri.EscapeDataString(id),
            new {new_password=password,logout_devices=true},cancellationToken);
        return new(response.IsSuccessStatusCode,response.IsSuccessStatusCode?"password_reset":"matrix_reset_failed");
    });
    private static async Task<AdminResult> SafeMutationAsync(Func<Task<AdminResult>> mutation)
    {
        try { return await mutation(); }
        catch(Exception e) when(e is HttpRequestException or TaskCanceledException or JsonException)
        { return new(false,"matrix_unavailable"); }
    }
    private async Task<HttpResponseMessage> SendAsync(HttpMethod method,string path,object? body,CancellationToken token)
    {
        using var request=new HttpRequestMessage(method,path);request.Headers.Authorization=new AuthenticationHeaderValue("Bearer",_token);
        if(body is not null) request.Content=JsonContent.Create(body);
        return await _http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,token);
    }
    private static string UserPath(string id)=>"/_synapse/admin/v2/users/"+Uri.EscapeDataString(id);
    private static string? Text(JsonElement e,string key)=>e.TryGetProperty(key,out var v)&&v.ValueKind==JsonValueKind.String?v.GetString():null;
    private static bool Flag(JsonElement e,string key)=>e.TryGetProperty(key,out var v)&&(v.ValueKind==JsonValueKind.True||(v.ValueKind==JsonValueKind.Number&&v.GetInt32()!=0));
    private static DateTimeOffset? Timestamp(JsonElement e,string key)=>e.TryGetProperty(key,out var v)&&v.ValueKind==JsonValueKind.Number&&v.TryGetInt64(out var n)&&n>0?DateTimeOffset.FromUnixTimeMilliseconds(n):null;
    private static MatrixAdminUser ParseUser(JsonElement e)=>new(Text(e,"name")!,Text(e,"displayname"),Flag(e,"admin"),Flag(e,"locked"),Flag(e,"suspended"),Flag(e,"deactivated"),Timestamp(e,"last_seen_ts"));
}
