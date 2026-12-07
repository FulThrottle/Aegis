using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aegis.Kms.Application.Administration;
using Aegis.Kms.Application.Sessions;
namespace Aegis.Kms.Api.Infrastructure;
public static class AdminBackendEndpoints
{
    public sealed record RpcCall(string Group,string Method,JsonElement[] Args);
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web);
    private static T Arg<T>(RpcCall c,int i)=>c.Args[i].Deserialize<T>(Json)!;
    public static void MapAdminBackend(this WebApplication app,string token)
    {
        var expected=SHA256.HashData(Encoding.UTF8.GetBytes(token));
        app.MapPost("/internal/admin/rpc",async(HttpContext context,RpcCall call,IAdminAccountStore accounts,IMatrixAdminGateway matrix,IAccountSessionService sessions,IDeviceAccessStore devices,CancellationToken ct)=>
        {
            context.Response.Headers.CacheControl="no-store";
            var provided=context.Request.Headers.Authorization.ToString();
            if(provided.Length>512||!provided.StartsWith("Bearer ")||!CryptographicOperations.FixedTimeEquals(expected,SHA256.HashData(Encoding.UTF8.GetBytes(provided[7..])))) return Results.Unauthorized();
            try
            {
                object? result;
                switch((call.Group,call.Method))
                {
                    case ("accounts","CreateSuspendedAsync"):
                        if(call.Args?.Length!=2) return Results.BadRequest();
                        result=await accounts.CreateSuspendedAsync(Arg<string>(call,0),Arg<string>(call,1),ct);break;
                    case ("accounts","SetStateAsync"):
                        if(call.Args?.Length!=3) return Results.BadRequest();
                        result=await accounts.SetStateAsync(Arg<string>(call,0),Arg<bool>(call,1),Arg<string>(call,2),ct);break;
                    case ("accounts","RevokeSessionsAsync"):
                        if(call.Args?.Length!=2) return Results.BadRequest();
                        result=await accounts.RevokeSessionsAsync(Arg<string>(call,0),Arg<string>(call,1),ct);break;
                    case ("accounts","SetSyncStateAsync"):
                        if(call.Args?.Length!=4) return Results.BadRequest();
                        await accounts.SetSyncStateAsync(Arg<string>(call,0),Arg<string>(call,1),Arg<string>(call,2),Arg<string>(call,3),ct);result=new {succeeded=true};break;
                    case ("accounts","ReadAccountsAsync"):
                        if(call.Args?.Length!=0) return Results.BadRequest();
                        result=await accounts.ReadAccountsAsync(ct);break;
                    case ("accounts","ReadEventsAsync"):
                        if(call.Args?.Length!=1) return Results.BadRequest();
                        result=await accounts.ReadEventsAsync(Arg<string?>(call,0),ct);break;
                    case ("accounts","ReadActivityAsync"):
                        if(call.Args?.Length!=1) return Results.BadRequest();
                        result=await accounts.ReadActivityAsync(Arg<string>(call,0),ct);break;
                    case ("accounts","RecordEventAsync"):
                        if(call.Args?.Length!=4) return Results.BadRequest();
                        await accounts.RecordEventAsync(Arg<string>(call,0),Arg<string>(call,1),Arg<string>(call,2),Arg<string>(call,3),ct);result=new {succeeded=true};break;
                    case ("matrix","ListAsync"):
                        if(call.Args?.Length!=2) return Results.BadRequest();
                        result=await matrix.ListAsync(Arg<string?>(call,0),Arg<string?>(call,1),ct);break;
                    case ("matrix","FindAsync"):
                        if(call.Args?.Length!=1) return Results.BadRequest();
                        result=await matrix.FindAsync(Arg<string>(call,0),ct);break;
                    case ("matrix","CreateAsync"):
                        if(call.Args?.Length!=3) return Results.BadRequest();
                        result=await matrix.CreateAsync(Arg<string>(call,0),Arg<string>(call,1),Arg<string>(call,2),ct);break;
                    case ("matrix","SetBlockedAsync"):
                        if(call.Args?.Length!=2) return Results.BadRequest();
                        if(await matrix.FindAsync(Arg<string>(call,0),ct) is not {IsAdmin:false,Deactivated:false}) return Results.StatusCode(403);
                        result=await matrix.SetBlockedAsync(Arg<string>(call,0),Arg<bool>(call,1),ct);break;
                    case ("matrix","ReadDevicesAsync"):
                        if(call.Args?.Length!=1) return Results.BadRequest();
                        result=await matrix.ReadDevicesAsync(Arg<string>(call,0),ct);break;
                    case ("matrix","LogoutDevicesAsync"):
                        if(call.Args?.Length!=1) return Results.BadRequest();
                        if(await matrix.FindAsync(Arg<string>(call,0),ct) is not {IsAdmin:false,Deactivated:false}) return Results.StatusCode(403);
                        result=await matrix.LogoutDevicesAsync(Arg<string>(call,0),ct);break;
                    case ("matrix","ResetPasswordAsync"):
                        if(call.Args?.Length!=2) return Results.BadRequest();
                        if(await matrix.FindAsync(Arg<string>(call,0),ct) is not {IsAdmin:false,Deactivated:false}) return Results.StatusCode(403);
                        result=await matrix.ResetPasswordAsync(Arg<string>(call,0),Arg<string>(call,1),ct);break;
                    case ("sessions","IssueActivationCodeAsync"):
                        if(call.Args?.Length!=1) return Results.BadRequest();
                        result=await sessions.IssueActivationCodeAsync(Arg<IssueActivationCodeRequest>(call,0),ct);break;
                    case ("devices","ListAsync"):
                        if(call.Args?.Length!=0) return Results.BadRequest();
                        result=await devices.ListAsync(ct);break;
                    case ("devices","DecideAsync"):
                        if(call.Args?.Length!=3) return Results.BadRequest();
                        result=await devices.DecideAsync(Arg<string>(call,0),Arg<string>(call,1),Arg<string>(call,2),ct);break;
                    default:return Results.BadRequest();
                }
                return Results.Json(result);
            }
            catch(Exception e) when(e is JsonException or ArgumentException or IndexOutOfRangeException) {return Results.BadRequest();}
        });
    }
}
