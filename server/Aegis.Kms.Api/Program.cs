using Aegis.Kms.Api.Contracts;
using Aegis.Kms.Api.Infrastructure;
using Aegis.Kms.Application.Abstractions;
using Aegis.Kms.Application.Keys;
using Aegis.Kms.Application.Policies;
using Aegis.Kms.Application.Sessions;
using Aegis.Kms.Application.Registrations;
using Aegis.Kms.Infrastructure.Fakes;
using Aegis.Kms.Infrastructure.Administration;
using Aegis.Kms.Application.Administration;
using Aegis.Kms.Infrastructure.Keys;
using Aegis.Kms.Infrastructure.Persistence;
using Aegis.Kms.Infrastructure.Sessions;
using System.Security.Cryptography;
using System.Text;

if(args.Contains("--health")) { using var probe=new HttpClient {Timeout=TimeSpan.FromSeconds(3)}; (await probe.GetAsync("http://127.0.0.1:8080/kms/v1/health/ready")).EnsureSuccessStatusCode(); return; }
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 64 * 1024);
if (Environment.GetEnvironmentVariable("AEGIS_SERVER_SECRETS_FILE") is { } secretsFile)
    builder.Configuration.AddJsonFile(secretsFile, optional:false, reloadOnChange:false);
var databasePath = builder.Configuration["Kms:DatabasePath"] ??
    Path.Combine(AppContext.BaseDirectory, "data", "aegis-kms-development.db");
if (builder.Configuration["Kms:PostgresConnectionString"] is null) Directory.CreateDirectory(Path.GetDirectoryName(databasePath)!);
var pgConnection = builder.Configuration["Kms:PostgresConnectionString"];
builder.Services.AddSingleton(pgConnection is null ? SqliteKmsOptions.DevelopmentFile(databasePath) : SqliteKmsOptions.Postgres(pgConnection));
builder.Services.AddSingleton<SqliteKmsSchema>();
builder.Services.AddSingleton<IServerClock, SystemServerClock>();
builder.Services.AddSingleton<IMonotonicSecurityRevisionStore>(
    new FileMonotonicSecurityRevisionStore(builder.Configuration["Kms:RevisionPath"] ?? databasePath + ".revision"));
builder.Services.AddSingleton<SqliteDocumentPolicyStore>();
builder.Services.AddSingleton<IDocumentPolicyStore>(provider =>
    provider.GetRequiredService<SqliteDocumentPolicyStore>());
builder.Services.AddSingleton<IKmsStateStore>(provider =>
    provider.GetRequiredService<SqliteDocumentPolicyStore>());
builder.Services.AddSingleton<IWrappedDocumentKeyStore>(provider =>
    provider.GetRequiredService<SqliteDocumentPolicyStore>());
builder.Services.AddSingleton<IDocumentRegistrationStore>(provider =>
    provider.GetRequiredService<SqliteDocumentPolicyStore>());
builder.Services.AddSingleton<SqliteAccountSessionService>();
builder.Services.AddSingleton<IAccountSessionService>(provider =>
    provider.GetRequiredService<SqliteAccountSessionService>());
builder.Services.AddSingleton<IRecipientDirectory, SqliteRecipientDirectory>();
builder.Services.AddSingleton<RecipientDocumentReleaseService>();

builder.Services.AddSingleton<SqliteDeviceAccessStore>();
builder.Services.AddSingleton<IDeviceAccessStore>(p=>p.GetRequiredService<SqliteDeviceAccessStore>());
builder.Services.AddSingleton<WebDeviceAccessService>();
var matrixIdentityUri = new Uri(builder.Configuration["Kms:MatrixBaseUri"] ?? "http://localhost:18008/");
if (matrixIdentityUri.AbsoluteUri != "http://localhost:18008/" &&
    !(builder.Configuration.GetValue<bool>("Kms:ContainerNetwork") && matrixIdentityUri.AbsoluteUri == "http://synapse:8008/"))
    throw new InvalidOperationException("Device identity bootstrap is authorized only for the local Synapse at localhost:18008.");
builder.Services.AddSingleton(new MatrixSessionIdentityVerifier(new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
    { BaseAddress = matrixIdentityUri, Timeout = TimeSpan.FromSeconds(10), MaxResponseContentBufferSize = 16384 }));
var adminServiceToken = builder.Configuration["AdminBackend:Token"];
if (adminServiceToken is not null)
{
    if (adminServiceToken.Length < 43) throw new InvalidOperationException("Admin backend credential too short.");
    builder.Services.AddSingleton<IAdminAccountStore, SqliteAdminAccountStore>();
    builder.Services.AddSingleton<IMatrixAdminGateway>(new SynapseAdminGateway(new HttpClient(new HttpClientHandler { AllowAutoRedirect=false })
        {BaseAddress=matrixIdentityUri,Timeout=TimeSpan.FromSeconds(15)},builder.Configuration["AdminBackend:MatrixToken"] ?? throw new InvalidOperationException("Missing backend Matrix credential."),builder.Configuration.GetValue<bool>("Kms:ContainerNetwork")));
}
var app = builder.Build();
await app.Services.GetRequiredService<SqliteKmsSchema>().InitializeAsync();
var provision = builder.Configuration["Kms:ProvisionMatrixUser"];
if (!string.IsNullOrWhiteSpace(provision))
{
    if (!provision.StartsWith('@') || !provision.Contains(':') || provision.Any(char.IsWhiteSpace))
        throw new InvalidOperationException("Provision a valid Matrix user ID.");
    var sessions = app.Services.GetRequiredService<IAccountSessionService>();
    var status = await sessions.ProvisionAccountAsync(provision);
    if (status != SessionMutationStatus.Succeeded) throw new InvalidOperationException("Provisioning failed.");
    var code = await sessions.IssueActivationCodeAsync(new(provision, "local-operator", TimeSpan.FromHours(1)));
    if (code.Status != SessionMutationStatus.Succeeded) throw new InvalidOperationException("Code issuance failed.");
    Console.WriteLine(code.ActivationCode); // Explicit local operator command; display once, never log/store the code.
    return;
}
app.UseMiddleware<CorrelationIdMiddleware>();

app.MapPost(KmsApiRoutes.EnrollRecipient, EnrollRecipientAsync);
app.MapPost(KmsApiRoutes.Activate, ActivateSessionAsync);
app.MapPost(KmsApiRoutes.RefreshSession, RefreshSessionAsync);
app.MapPost(KmsApiRoutes.BeginRegistration, BeginRegistrationAsync);
app.MapPost(KmsApiRoutes.CompleteRegistration, CompleteRegistrationAsync);
app.MapPost(KmsApiRoutes.ConfirmDelivery, (HttpContext c, DeliveryUpdateRequest r, IAccountSessionService s, IDocumentPolicyStore p, CancellationToken t) => UpdateDeliveryAsync(c,r,true,s,p,t));
app.MapPost(KmsApiRoutes.ReportDeliveryFailure, (HttpContext c, DeliveryUpdateRequest r, IAccountSessionService s, IDocumentPolicyStore p, CancellationToken t) => UpdateDeliveryAsync(c,r,false,s,p,t));
app.MapPost(KmsApiRoutes.AuthorizeOpen, AuthorizeOpenAsync);
app.MapPost(KmsApiRoutes.RetryRelease, AuthorizeOpenAsync);
app.MapPost(KmsApiRoutes.RevokeDocument, RevokeAsync);
app.MapGet(KmsApiRoutes.DocumentStatus, ReadStatusAsync);

app.MapGet(KmsApiRoutes.Live, (HttpContext context) => Results.Ok(Envelope(
    context, "succeeded", new KmsHealthData("live"), error: null)));

app.MapGet(KmsApiRoutes.Ready, async (
    HttpContext context,
    IKmsStateStore stateStore,
    CancellationToken cancellationToken) =>
{
    var ready = await stateStore.IsReadyAsync(cancellationToken);
    return ready
        ? Results.Ok(Envelope(context, "succeeded", new KmsHealthData("ready"), error: null))
        : Results.Json(
            Envelope<KmsHealthData>(context, "failed", data: null,
                new KmsApiError("service_not_ready", Retryable: true)),
            statusCode: StatusCodes.Status503ServiceUnavailable);
});

app.MapDeviceAccess();
app.MapWebDeviceAccess();
if (adminServiceToken is not null) app.MapAdminBackend(adminServiceToken);
app.Run();

static async Task<IResult> ActivateSessionAsync(
    HttpContext context,
    ActivationExchangeRequest request,
    IAccountSessionService sessions,
    CancellationToken cancellationToken)
{
    var validation = OperationRequestValidator.Validate(context, request.OperationId);
    if (validation != OperationRequestValidationStatus.Valid)
    {
        return OperationValidationFailure(context, validation);
    }

    var result = await sessions.ExchangeActivationCodeAsync(
        new(request.ActivationCode, request.DeviceLabel, request.OperationId), cancellationToken);
    return SessionResult(context, result);
}

static async Task<IResult> RefreshSessionAsync(
    HttpContext context,
    SessionRefreshRequest request,
    IAccountSessionService sessions,
    CancellationToken cancellationToken)
{
    var validation = OperationRequestValidator.Validate(context, request.OperationId);
    if (validation != OperationRequestValidationStatus.Valid)
    {
        return OperationValidationFailure(context, validation);
    }

    var result = await sessions.RefreshAsync(
        new Aegis.Kms.Application.Sessions.RefreshSessionRequest(request.RefreshCredential, request.OperationId),
        cancellationToken);
    return SessionResult(context, result);
}

static async Task<IResult> AuthorizeOpenAsync(
    HttpContext context,
    AuthorizeOpenRequest request,
    IAccountSessionService sessions,
    IServiceProvider services,
    CancellationToken cancellationToken)
{
    var operationValidation = OperationRequestValidator.Validate(context, request.OperationId);
    if (operationValidation != OperationRequestValidationStatus.Valid)
    {
        return OperationValidationFailure(context, operationValidation);
    }

    if (!TryGetBearerToken(context, out var token) ||
        !IsSafeIdentifier(request.DocumentId) || !IsSafeIdentifier(request.GrantReference) ||
        !IsDigest(request.PackageDigest) || !IsDigest(request.PolicyDigest) ||
        !IsDigest(request.RegistrationContextDigest))
    {
        return SafeFailure(context, 400, "invalid_request", false);
    }

    var session = await sessions.AuthenticateAsync(token, cancellationToken);
    if (session is null)
    {
        return SafeFailure(context, 401, "session_invalid", false);
    }

    var releaseService = services.GetService<RecipientDocumentReleaseService>();
    if (releaseService is null)
    {
        return SafeFailure(context, 503, "provider_unavailable", true);
    }

    var requestDigest = ComputeRequestDigest(request);
    var result = await releaseService.AuthorizeAsync(
        new Aegis.Kms.Application.Policies.AuthorizeDocumentRequest(
            session.AccountId,
            session.SessionId,
            request.DocumentId,
            request.GrantReference,
            request.OperationId,
            requestDigest,
            request.PackageDigest,
            request.PolicyDigest,
            request.RegistrationContextDigest),
        cancellationToken);

    if (result.Succeeded && result.WrappedKey is not null && result.ReleaseSessionId is not null && result.ExpiresAt is not null)
    {
        var encoded = Convert.ToBase64String(result.WrappedKey.Content)
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return Results.Ok(Envelope(context, "succeeded",
            new ReleaseResponse(result.ReleaseSessionId, encoded, result.ExpiresAt.Value, result.WrappedKey.KeyId, result.WrappedKey.Algorithm), error: null));
    }

    return result.Status switch
    {
        PolicyAuthorizationStatus.InvalidRequest => SafeFailure(context, 400, "invalid_request", false),
        PolicyAuthorizationStatus.SessionInvalid => SafeFailure(context, 401, "session_invalid", false),
        PolicyAuthorizationStatus.Expired => SafeFailure(context, 410, "expired", false),
        PolicyAuthorizationStatus.Revoked => SafeFailure(context, 403, "revoked", false),
        PolicyAuthorizationStatus.AlreadyRedeemed => SafeFailure(context, 409, "already_redeemed", false),
        PolicyAuthorizationStatus.IdempotencyConflict => SafeFailure(context, 409, "idempotency_conflict", false),
        PolicyAuthorizationStatus.TemporarilyUnavailable =>
            SafeFailure(context, 503, "provider_unavailable", true),
        _ => SafeFailure(context, 404, "document_unavailable", false)
    };
}

static async Task<IResult> BeginRegistrationAsync(HttpContext context, BeginDocumentRegistrationRequest request,
    IAccountSessionService sessions, IDocumentRegistrationStore registrations, IServiceProvider services,
    CancellationToken cancellationToken)
{
    var validation = OperationRequestValidator.Validate(context, request.OperationId);
    if (validation != OperationRequestValidationStatus.Valid) return OperationValidationFailure(context, validation);
    if (!TryGetBearerToken(context, out var token) || !IsSafeIdentifier(request.RecipientId) ||
        request.PackageVersion != 3 || !ProtectedDocumentContentTypePolicy.IsSupported(request.ContentType) ||
        request.CiphertextLength is < 1 or > 33537988)
        return SafeFailure(context, 400, "invalid_request", false);
    var session = await sessions.AuthenticateAsync(token, cancellationToken);
    if (session is null) return SafeFailure(context, 401, "session_invalid", false);
    var directory = services.GetRequiredService<IRecipientDirectory>();
    var descriptor = await directory.FindAsync(request.RecipientId, cancellationToken);
    if (descriptor is null) return SafeFailure(context, 404, "recipient_unavailable", false);
    if (request.TimeToLiveSeconds is not >= 60 or > 86400) return SafeFailure(context, 400, "invalid_request", false);
    var expiresAt = services.GetRequiredService<IServerClock>().UtcNow.AddSeconds(request.TimeToLiveSeconds.Value);
    var digest = ComputeDigest("Aegis.Kms.BeginRegistration.v1", session.AccountId, request.RecipientId,
        request.PackageVersion.ToString(), request.ContentType, request.CiphertextLength.ToString(),
        request.TimeToLiveSeconds.Value.ToString(), request.OneOpen.ToString(), request.OperationId.ToString("D"));
    var result = await registrations.BeginAsync(new(session.AccountId, descriptor.AccountId, expiresAt,
        request.OneOpen, request.OperationId, digest, descriptor.KeyId, descriptor.Algorithm, descriptor.PublicKey), cancellationToken);
    if (result.Status == RegistrationStatus.Succeeded && result.Context is { } data)
        return Results.Ok(Envelope(context, "succeeded", new RegistrationContextResponse(data.RegistrationId,
            data.DocumentId, data.GrantReference, data.PolicyDigest, data.RegistrationContextDigest,
            data.WrappingKeyId, data.WrappingAlgorithm, data.WrappingPublicKey, data.CreatedAt, data.ExpiresAt), null));
    return RegistrationFailure(context, result.Status);
}

static async Task<IResult> CompleteRegistrationAsync(HttpContext context, CompleteDocumentRegistrationRequest request,
    IAccountSessionService sessions, IDocumentRegistrationStore registrations, CancellationToken cancellationToken)
{
    var validation = OperationRequestValidator.Validate(context, request.OperationId);
    if (validation != OperationRequestValidationStatus.Valid) return OperationValidationFailure(context, validation);
    if (!TryGetBearerToken(context, out var token) || !IsSafeIdentifier(request.RegistrationId) ||
        !IsSafeIdentifier(request.DocumentId) || !IsSafeIdentifier(request.GrantReference) ||
        !IsDigest(request.PackageDigest) || !IsDigest(request.AadDigest) || !IsDigest(request.PolicyDigest) ||
        request.WrappingAlgorithm != "RSA-OAEP-256-RECIPIENT" || !IsDigest(request.WrappingKeyId) ||
        !TryDecodeBounded(request.WrappedDataKey, 512, out var wrapped))
        return SafeFailure(context, 400, "invalid_request", false);
    try
    {
        if (wrapped.Length is not (256 or 384 or 512)) return SafeFailure(context, 400, "invalid_request", false);
        var session = await sessions.AuthenticateAsync(token, cancellationToken);
        if (session is null) return SafeFailure(context, 401, "session_invalid", false);
        var digest = ComputeDigest("Aegis.Kms.CompleteRegistration.v1", request.RegistrationId, request.DocumentId,
            request.GrantReference, request.WrappingKeyId, request.WrappingAlgorithm, request.WrappedDataKey,
            request.PackageDigest, request.AadDigest, request.PolicyDigest, request.OperationId.ToString("D"));
        var result = await registrations.CompleteAsync(new(session.AccountId, request.RegistrationId, request.DocumentId,
            request.GrantReference, request.WrappingKeyId, request.WrappingAlgorithm, wrapped, request.PackageDigest,
            request.AadDigest, request.PolicyDigest, request.OperationId, digest), cancellationToken);
        return result.Status is RegistrationStatus.Succeeded or RegistrationStatus.AlreadyCompleted
            ? Results.Ok(Envelope(context, "succeeded", new MutationReceiptResponse(request.RegistrationId,
                result.Status == RegistrationStatus.AlreadyCompleted ? "already_completed" : "ready_for_delivery"), null))
            : RegistrationFailure(context, result.Status);
    }
    finally { CryptographicOperations.ZeroMemory(wrapped); }
}

static async Task<IResult> UpdateDeliveryAsync(HttpContext context, DeliveryUpdateRequest request, bool delivered,
    IAccountSessionService sessions, IDocumentPolicyStore policies, CancellationToken cancellationToken)
{
    var validation = OperationRequestValidator.Validate(context, request.OperationId);
    if (validation != OperationRequestValidationStatus.Valid) return OperationValidationFailure(context, validation);
    if (!TryGetBearerToken(context, out var token) || !IsSafeIdentifier(request.DocumentId) ||
        !IsSafeIdentifier(request.GrantReference) || !IsSafeIdentifier(request.ReferenceOrFailureCategory))
        return SafeFailure(context, 400, "invalid_request", false);
    var session = await sessions.AuthenticateAsync(token, cancellationToken);
    if (session is null) return SafeFailure(context, 401, "session_invalid", false);
    var digest = ComputeDigest(delivered ? "Aegis.Kms.ConfirmDelivery.v1" : "Aegis.Kms.ReportDeliveryFailure.v1",
        request.DocumentId, request.GrantReference, request.ReferenceOrFailureCategory, request.OperationId.ToString("D"));
    var storedReference = delivered
        ? Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(request.ReferenceOrFailureCategory)))
            .TrimEnd('=').Replace('+','-').Replace('/','_')
        : request.ReferenceOrFailureCategory switch { "handoff_failed" or "receipt_missing" => request.ReferenceOrFailureCategory, _ => "unspecified" };
    var result = await policies.UpdateDeliveryAsync(new(session.AccountId, request.DocumentId, request.GrantReference,
        request.OperationId, digest, delivered, storedReference), cancellationToken);
    return result.Status is PolicyMutationStatus.Succeeded or PolicyMutationStatus.AlreadyCompleted
        ? Results.Ok(Envelope(context, "succeeded", new MutationReceiptResponse(request.DocumentId,
            delivered ? "available" : "delivery_failed"), null))
        : result.Status == PolicyMutationStatus.IdempotencyConflict
            ? SafeFailure(context, 409, "idempotency_conflict", false)
            : SafeFailure(context, result.Status == PolicyMutationStatus.TemporarilyUnavailable ? 503 : 404,
                result.Status == PolicyMutationStatus.TemporarilyUnavailable ? "temporarily_unavailable" : "document_unavailable",
                result.Status == PolicyMutationStatus.TemporarilyUnavailable);
}

static IResult RegistrationFailure(HttpContext context, RegistrationStatus status) => status switch
{
    RegistrationStatus.InvalidRequest => SafeFailure(context, 400, "invalid_request", false),
    RegistrationStatus.IdempotencyConflict => SafeFailure(context, 409, "idempotency_conflict", false),
    RegistrationStatus.AccountUnavailable or RegistrationStatus.RecipientUnavailable => SafeFailure(context, 403, "account_unavailable", false),
    RegistrationStatus.TemporarilyUnavailable => SafeFailure(context, 503, "temporarily_unavailable", true),
    _ => SafeFailure(context, 404, "registration_unavailable", false)
};

static bool TryGetBearerToken(HttpContext context, out string token)
{
    token = string.Empty;
    var authorization = context.Request.Headers.Authorization.ToString();
    const string prefix = "Bearer ";
    if (!authorization.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return false;
    token = authorization[prefix.Length..].Trim();
    return token.Length is > 0 and <= 4096 && !token.Any(char.IsWhiteSpace);
}

static bool IsSafeIdentifier(string value) =>
    !string.IsNullOrWhiteSpace(value) && value.Length <= 255 && !value.Any(char.IsControl);

static bool IsDigest(string value)
{
    if (value?.Length != 43 || value.Any(character =>
        !(char.IsAsciiLetterOrDigit(character) || character is '-' or '_'))) return false;
    try
    {
        var bytes = Convert.FromBase64String(value.Replace('-', '+').Replace('_', '/') + "=");
        return bytes.Length == 32;
    }
    catch (FormatException) { return false; }
}

static string ComputeRequestDigest(AuthorizeOpenRequest request)
{
    return ComputeDigest(
        "Aegis.Kms.AuthorizeOpen.v1", request.DocumentId, request.GrantReference,
        request.PackageDigest, request.PolicyDigest, request.RegistrationContextDigest,
        request.OperationId.ToString("D"));
}

static string ComputeDigest(params string[] values)
{
    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    foreach (var value in values)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        hash.AppendData(BitConverter.GetBytes(System.Net.IPAddress.HostToNetworkOrder(bytes.Length)));
        hash.AppendData(bytes);
    }
    return Convert.ToHexString(hash.GetHashAndReset());
}

static bool TryDecodeBounded(string value, int maximumLength, out byte[] bytes)
{
    bytes = [];
    try
    {
        bytes = Convert.FromBase64String(value.Replace('-', '+').Replace('_', '/') + new string('=', (4 - value.Length % 4) % 4));
        return bytes.Length is > 0 && bytes.Length <= maximumLength;
    }
    catch (FormatException) { return false; }
}

static IResult SessionResult(HttpContext context, SessionMutationResult result)
{
    if (result.Status == SessionMutationStatus.Succeeded && result.Credentials is not null)
    {
        var credentials = result.Credentials;
        return Results.Ok(Envelope(context, "succeeded", new SessionResponse(
            credentials.AccountId,
            credentials.SessionId,
            credentials.AccessToken,
            credentials.AccessTokenExpiresAt,
            credentials.RefreshCredential,
            credentials.RefreshCredentialExpiresAt), error: null));
    }

    return result.Status switch
    {
        SessionMutationStatus.InvalidRequest => SafeFailure(context, 400, "invalid_request", false),
        SessionMutationStatus.CodeExpired => SafeFailure(context, 401, "activation_expired", false),
        SessionMutationStatus.CodeInvalidOrConsumed => SafeFailure(context, 401, "activation_invalid", false),
        SessionMutationStatus.SessionInvalidOrExpired => SafeFailure(context, 401, "session_invalid", false),
        SessionMutationStatus.AccountUnavailable => SafeFailure(context, 403, "account_unavailable", false),
        _ => SafeFailure(context, 503, "temporarily_unavailable", true)
    };
}

static IResult OperationValidationFailure(
    HttpContext context,
    OperationRequestValidationStatus validation) =>
    validation == OperationRequestValidationStatus.Conflict
        ? SafeFailure(context, 409, "idempotency_conflict", false)
        : SafeFailure(context, 400, "invalid_request", false);

static IResult SafeFailure(HttpContext context, int statusCode, string code, bool retryable) => Results.Json(
    Envelope<object>(context, "failed", data: null, new KmsApiError(code, retryable)),
    statusCode: statusCode);

static KmsApiEnvelope<T> Envelope<T>(HttpContext context, string status, T? data, KmsApiError? error) =>
    new(
        KmsApiRoutes.ApiVersion,
        status,
        data,
        error,
        DateTimeOffset.UtcNow,
        (string)context.Items[CorrelationIdMiddleware.ItemKey]!);



static async Task<IResult> EnrollRecipientAsync(HttpContext context, EnrollRecipientRequest request,
    IAccountSessionService sessions, IRecipientDirectory directory, CancellationToken cancellationToken)
{
    var validation = OperationRequestValidator.Validate(context, request.OperationId);
    if (validation != OperationRequestValidationStatus.Valid) return OperationValidationFailure(context, validation);
    if (!TryGetBearerToken(context, out var token)) return SafeFailure(context, 401, "session_invalid", false);
    var session = await sessions.AuthenticateAsync(token, cancellationToken);
    if (session is null) return SafeFailure(context, 401, "session_invalid", false);
    var result = await directory.EnrollAsync(session.AccountId, request.KeyId, request.Algorithm, request.PublicKey, cancellationToken);
    return result == RecipientEnrollmentStatus.Succeeded
        ? Results.Ok(Envelope(context, "succeeded", new MutationReceiptResponse(request.KeyId, "enrolled"), null))
        : SafeFailure(context, result == RecipientEnrollmentStatus.KeyReplacementDenied ? 409 : 400, "enrollment_denied", false);
}



static async Task<IResult> RevokeAsync(HttpContext context, RevokeDocumentRequest request,
    IAccountSessionService sessions, IDocumentPolicyStore policies, CancellationToken cancellationToken)
{
    var validation = OperationRequestValidator.Validate(context, request.OperationId);
    if (validation != OperationRequestValidationStatus.Valid) return OperationValidationFailure(context, validation);
    if (!TryGetBearerToken(context, out var token) || !IsSafeIdentifier(request.DocumentId)) return SafeFailure(context, 400, "invalid_request", false);
    var session = await sessions.AuthenticateAsync(token, cancellationToken);
    if (session is null) return SafeFailure(context, 401, "session_invalid", false);
    var result = await policies.RevokeAsync(new(session.AccountId, request.DocumentId, request.OperationId,
        ComputeDigest("Aegis.Revoke.v1", request.DocumentId, request.ReasonCategory, request.OperationId.ToString("D")), request.ReasonCategory), cancellationToken);
    return result.Status is PolicyMutationStatus.Succeeded or PolicyMutationStatus.AlreadyCompleted
        ? Results.Ok(Envelope(context, "succeeded", new MutationReceiptResponse(request.DocumentId, "revoked"), null))
        : SafeFailure(context, 404, "document_unavailable", false);
}

static async Task<IResult> ReadStatusAsync(HttpContext context, string documentId,
    IAccountSessionService sessions, IDocumentPolicyStore policies, CancellationToken cancellationToken)
{
    if (!TryGetBearerToken(context, out var token)) return SafeFailure(context, 401, "session_invalid", false);
    var session = await sessions.AuthenticateAsync(token, cancellationToken);
    if (session is null) return SafeFailure(context, 401, "session_invalid", false);
    var state = await policies.ReadStatusAsync(session.AccountId, documentId, cancellationToken);
    return state is null ? SafeFailure(context, 404, "document_unavailable", false)
        : Results.Ok(Envelope(context, "succeeded", new DocumentStatusResponse(state.DocumentId, state.State,
            state.DeliveryState, state.ExpiresAt, state.OneOpen), null));
}

public partial class Program;
