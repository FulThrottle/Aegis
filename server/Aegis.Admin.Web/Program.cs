using System.Security.Claims;
using System.Threading.RateLimiting;
using Aegis.Kms.Application.Administration;
using Aegis.Kms.Application.Policies;
using Aegis.Kms.Application.Sessions;
using Aegis.Kms.Infrastructure.Administration;
using Aegis.Kms.Infrastructure.Persistence;
using Aegis.Kms.Infrastructure.Sessions;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HostFiltering;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

if(args.Contains("--hash-password"))
{
    var password=Console.ReadLine() ?? throw new InvalidOperationException("Password is required through stdin.");
    if(password.Length is < 16 or > 256) throw new InvalidOperationException("Use a 16–256 character password.");
    Console.WriteLine(new PasswordHasher<string>(Options.Create(new PasswordHasherOptions { IterationCount=210_000 })).HashPassword("admin",password));
    return;
}
if(args.Contains("--health")) { using var probe=new HttpClient {Timeout=TimeSpan.FromSeconds(3)}; (await probe.GetAsync("http://127.0.0.1:8080/Login")).EnsureSuccessStatusCode(); return; }
var builder=WebApplication.CreateBuilder(new WebApplicationOptions {Args=args,ContentRootPath=AppContext.BaseDirectory});
if(Environment.GetEnvironmentVariable("AEGIS_SERVER_SECRETS_FILE") is {} secretFile) builder.Configuration.AddJsonFile(secretFile,optional:false,reloadOnChange:false);
var authFile=builder.Configuration["Admin:AuthFile"] ?? throw new InvalidOperationException("Initialize the isolated admin credential file first.");
builder.Configuration.AddJsonFile(authFile,optional:false,reloadOnChange:false);
var username=builder.Configuration["Admin:Username"] ?? throw new InvalidOperationException("Admin username missing.");
var hash=builder.Configuration["Admin:PasswordHash"] ?? throw new InvalidOperationException("Admin hash missing.");
var runtime=builder.Configuration["Admin:RuntimePath"] ?? throw new InvalidOperationException("Admin runtime path missing.");
var database=builder.Configuration["Kms:DatabasePath"];
var backendUri=builder.Configuration["Admin:BackendUri"];
var matrixToken=builder.Configuration["Admin:MatrixAccessToken"];
var server=builder.Configuration["Admin:MatrixServerName"] ?? "aegis.localhost";
Directory.CreateDirectory(runtime);
builder.WebHost.UseUrls(builder.Configuration["Admin:ListenUri"] ?? "http://127.0.0.1:18082");
builder.WebHost.ConfigureKestrel(o=>o.Limits.MaxRequestBodySize=64*1024);
builder.Services.Configure<HostFilteringOptions>(o=>o.AllowedHosts=["localhost","127.0.0.1"]);
builder.Services.AddSingleton(new AdminLoginConfiguration(username,hash));
builder.Services.AddSingleton<IPasswordHasher<string>>(new PasswordHasher<string>(Options.Create(new PasswordHasherOptions { IterationCount=210_000 })));
var protection=builder.Services.AddDataProtection().SetApplicationName("AegisSandbox.Admin.Web").PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(runtime,"key-ring")));
if(OperatingSystem.IsWindows()) protection.ProtectKeysWithDpapi();
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(o=>
{
    o.Cookie.Name="AegisSandbox.Admin.Session";o.Cookie.HttpOnly=true;o.Cookie.SameSite=SameSiteMode.Strict;
    o.Cookie.SecurePolicy=CookieSecurePolicy.SameAsRequest;o.LoginPath="/Login";o.AccessDeniedPath="/Login";
    o.ExpireTimeSpan=TimeSpan.FromMinutes(15);o.SlidingExpiration=false;
    o.Events.OnValidatePrincipal=async context=>
    {
        if(context.Principal?.Identity?.Name!=username || !context.Principal.IsInRole("Administrator") || context.Principal.FindFirst("credential_version")?.Value!=new AdminLoginConfiguration(username,hash).Version)
        { context.RejectPrincipal();await context.HttpContext.SignOutAsync(); }
    };
});
builder.Services.AddAuthorization(o=>o.DefaultPolicy=new AuthorizationPolicyBuilder().RequireAuthenticatedUser().RequireRole("Administrator").Build());
builder.Services.AddAntiforgery(o=>{o.Cookie.Name="AegisSandbox.Admin.Antiforgery";o.Cookie.SameSite=SameSiteMode.Strict;o.Cookie.HttpOnly=true;});
builder.Services.AddRazorPages(o=>{o.Conventions.AuthorizeFolder("/");o.Conventions.AllowAnonymousToPage("/Login");o.Conventions.AllowAnonymousToPage("/Error");}).AddMvcOptions(o=>o.SuppressImplicitRequiredAttributeForNonNullableReferenceTypes=true);
builder.Services.AddRateLimiter(o=>
{
    o.RejectionStatusCode=429;
    o.GlobalLimiter=PartitionedRateLimiter.Create<HttpContext,string>(context=>context.Request.Path=="/Login"
        ? RateLimitPartition.GetFixedWindowLimiter(context.Connection.RemoteIpAddress?.ToString()??"local",_=>new FixedWindowRateLimiterOptions { PermitLimit=10,Window=TimeSpan.FromMinutes(1),QueueLimit=0 })
        : RateLimitPartition.GetNoLimiter("other"));
});
if(backendUri is not null)
{
    var backend=new HttpAdminBackend(new HttpClient(new HttpClientHandler {AllowAutoRedirect=false})
        {BaseAddress=new Uri(backendUri),Timeout=TimeSpan.FromSeconds(30)},builder.Configuration["Admin:BackendToken"] ?? throw new InvalidOperationException("Backend credential missing."));
    builder.Services.AddSingleton<IAdminAccountStore>(backend);
    builder.Services.AddSingleton<IAccountSessionService>(backend);
    builder.Services.AddSingleton<IMatrixAdminGateway>(backend);
    builder.Services.AddSingleton<IDeviceAccessStore>(backend);
    builder.Services.AddSingleton(p=>new AdminUserManagement(p.GetRequiredService<IMatrixAdminGateway>(),p.GetRequiredService<IAdminAccountStore>(),p.GetRequiredService<IAccountSessionService>(),server));
}
else
{
builder.Services.AddSingleton(SqliteKmsOptions.DevelopmentFile(database ?? throw new InvalidOperationException("Missing database path.")));builder.Services.AddSingleton<SqliteKmsSchema>();
builder.Services.AddSingleton<IServerClock,SystemServerClock>();
builder.Services.AddSingleton<IMonotonicSecurityRevisionStore>(new FileMonotonicSecurityRevisionStore(database+".revision"));
builder.Services.AddSingleton<IAdminAccountStore,SqliteAdminAccountStore>();
builder.Services.AddSingleton<IAccountSessionService,SqliteAccountSessionService>();
builder.Services.AddSingleton<IMatrixAdminGateway>(new SynapseAdminGateway(new HttpClient(new HttpClientHandler { AllowAutoRedirect=false })
    {BaseAddress=new Uri(builder.Configuration["Admin:MatrixBaseUri"]??"http://localhost:18008"),Timeout=TimeSpan.FromSeconds(15)},matrixToken ?? throw new InvalidOperationException("Missing Matrix credential.")));
builder.Services.AddSingleton(p=>new AdminUserManagement(p.GetRequiredService<IMatrixAdminGateway>(),p.GetRequiredService<IAdminAccountStore>(),p.GetRequiredService<IAccountSessionService>(),server));
builder.Services.AddSingleton<IDeviceAccessStore,SqliteDeviceAccessStore>();
 }
var app=builder.Build();if(backendUri is null) await app.Services.GetRequiredService<SqliteKmsSchema>().InitializeAsync();
app.UseHostFiltering();
app.UseExceptionHandler("/Error");
app.Use(async(context,next)=>
{
    context.Response.Headers.CacheControl="no-store";
    context.Response.Headers["Content-Security-Policy"]="default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'";
    context.Response.Headers["X-Content-Type-Options"]="nosniff";context.Response.Headers["Referrer-Policy"]="no-referrer";
    await next();
});
app.UseStaticFiles();app.UseRouting();app.UseRateLimiter();app.UseAuthentication();app.UseAuthorization();
app.MapRazorPages();app.Run();
public sealed record AdminLoginConfiguration(string Username,string PasswordHash)
{
    public string Version => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(PasswordHash)));
}
