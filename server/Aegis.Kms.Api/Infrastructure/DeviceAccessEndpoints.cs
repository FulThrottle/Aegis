using Aegis.Kms.Application.Sessions;
using Aegis.Kms.Infrastructure.Sessions;
namespace Aegis.Kms.Api.Infrastructure;
public static class DeviceAccessEndpoints
{
    public static void MapDeviceAccess(this WebApplication app)
    {
        app.MapPost("/v1/device-access/challenge",async(HttpContext context,DeviceBegin request,MatrixSessionIdentityVerifier matrix,IDeviceAccessStore store,CancellationToken ct)=>
        {
            var account=await Identity(context,matrix,ct);if(account is null) return Results.Unauthorized();
            var result=await store.BeginAsync(account,request.PublicKey,request.Hostname,request.Purpose,ct);
            context.Response.Headers.CacheControl="no-store";
            return result is null?Results.Json(new {state="Unavailable"},statusCode:403):Results.Ok(result);
        });
        app.MapPost("/v1/device-access/complete",async(HttpContext context,DeviceComplete request,IDeviceAccessStore store,CancellationToken ct)=>
        {
            context.Response.Headers.CacheControl="no-store";
            if(request.ChallengeId?.Length is not (>0 and <=128) || request.Signature?.Length is not (>0 and <=1024)) return Results.BadRequest();
            return Results.Ok(await store.CompleteAsync(request.ChallengeId,request.Signature,ct));
        });
        app.MapPost("/v1/device-access/status",async(HttpContext context,DeviceRead request,MatrixSessionIdentityVerifier matrix,IDeviceAccessStore store,CancellationToken ct)=>
        {
            context.Response.Headers.CacheControl="no-store";var account=await Identity(context,matrix,ct);
            if(account is null) return Results.Unauthorized();
            if(request.KeyId?.Length!=64) return Results.BadRequest();
            var result=await store.ReadAsync(account,request.KeyId,ct);
            return result is null?Results.Json(new {state="NotRegistered"}):Results.Ok(result);
        });
    }
    private static Task<string?> Identity(HttpContext c,MatrixSessionIdentityVerifier matrix,CancellationToken ct)
    {var auth=c.Request.Headers.Authorization.ToString();return auth.StartsWith("Bearer ",StringComparison.Ordinal)?matrix.VerifyAsync(auth[7..],ct):Task.FromResult<string?>(null);}
    public sealed record DeviceBegin(string PublicKey,string Hostname,string Purpose);
    public sealed record DeviceComplete(string ChallengeId,string Signature);
    public sealed record DeviceRead(string KeyId);
}
