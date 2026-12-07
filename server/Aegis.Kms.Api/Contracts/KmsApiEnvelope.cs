namespace Aegis.Kms.Api.Contracts;

public sealed record KmsApiEnvelope<T>(
    string ApiVersion,
    string Status,
    T? Data,
    KmsApiError? Error,
    DateTimeOffset ServerTime,
    string CorrelationId);

public sealed record KmsApiError(string Code, bool Retryable);

public sealed record KmsHealthData(string State);
