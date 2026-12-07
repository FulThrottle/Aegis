namespace Aegis.Kms.Api.Contracts;

public static class KmsApiRoutes
{
    public const string ApiVersion = "v1";
    public const string EnrollRecipient = "/kms/v1/recipients/enroll";
    public const string BasePath = "/kms/v1";
    public const string CorrelationHeader = "X-Correlation-ID";
    public const string IdempotencyHeader = "Idempotency-Key";

    public const string Activate = BasePath + "/activation/exchange";
    public const string RefreshSession = BasePath + "/sessions/refresh";
    public const string BeginRegistration = BasePath + "/documents/registrations";
    public const string CompleteRegistration = BasePath + "/documents/registrations/complete";
    public const string ConfirmDelivery = BasePath + "/documents/delivery/confirm";
    public const string ReportDeliveryFailure = BasePath + "/documents/delivery/fail";
    public const string AuthorizeOpen = BasePath + "/documents/authorize-open";
    public const string RetryRelease = BasePath + "/documents/releases/retry";
    public const string RevokeDocument = BasePath + "/documents/revoke";
    public const string DocumentStatus = BasePath + "/documents/{documentId}/status";
    public const string Live = BasePath + "/health/live";
    public const string Ready = BasePath + "/health/ready";
}
