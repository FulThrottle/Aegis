using System.Text.Json;
using Aegis.Kms.Infrastructure.Sessions;
namespace Aegis.Kms.Api.Infrastructure;
public static class WebDeviceAccessEndpoints
{
    public sealed record Begin(string PublicKey,string Hostname,string Purpose);
    public sealed record Complete(string ChallengeId,string Signature,JsonElement Credential);
    public static void MapWebDeviceAccess(this WebApplication app)
    {
        var group=app.MapGroup("/v1/web-access");
        group.AddEndpointFilter(async(context,next)=>{
            var http=context.HttpContext;http.Response.Headers.CacheControl="no-store";
            if(http.Request.Headers.Origin!="http://localhost:18084")return Results.StatusCode(403);
            return await next(context);
        });
        group.MapPost("/options",async(HttpContext h,Begin b,MatrixSessionIdentityVerifier matrix,WebDeviceAccessService service,CancellationToken ct)=>{
            var account=await Identity(h,matrix,ct);if(account is null)return Results.Unauthorized();
            if(b.PublicKey?.Length is not (>0 and <=2048)||b.Hostname?.Length is not (>0 and <=64))return Results.BadRequest();
            var result=await service.BeginAsync(account,b.PublicKey,b.Hostname,b.Purpose,ct);return result is null?Results.StatusCode(403):Results.Ok(result);
        });
        group.MapPost("/complete",async(HttpContext h,Complete b,MatrixSessionIdentityVerifier matrix,WebDeviceAccessService service,CancellationToken ct)=>{
            var account=await Identity(h,matrix,ct);if(account is null)return Results.Unauthorized();
            if(b.ChallengeId?.Length is not (>0 and <=128)||b.Signature?.Length is not (>0 and <=1024))return Results.BadRequest();
            return Results.Ok(await service.CompleteAsync(account,b.ChallengeId,b.Signature,b.Credential,ct));
        });
    }
    private static Task<string?> Identity(HttpContext h,MatrixSessionIdentityVerifier m,CancellationToken ct)
    {var a=h.Request.Headers.Authorization.ToString();return a.StartsWith("Bearer ")?m.VerifyAsync(a[7..],ct):Task.FromResult<string?>(null);}
}
