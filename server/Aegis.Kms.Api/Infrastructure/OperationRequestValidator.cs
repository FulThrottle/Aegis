using Aegis.Kms.Api.Contracts;

namespace Aegis.Kms.Api.Infrastructure;

public enum OperationRequestValidationStatus
{
    Valid,
    Invalid,
    Conflict
}

public static class OperationRequestValidator
{
    public static OperationRequestValidationStatus Validate(HttpContext context, Guid operationId)
    {
        if (operationId == Guid.Empty)
        {
            return OperationRequestValidationStatus.Invalid;
        }

        var header = context.Request.Headers[KmsApiRoutes.IdempotencyHeader].ToString();
        if (!Guid.TryParse(header, out var headerOperationId))
        {
            return OperationRequestValidationStatus.Invalid;
        }

        return headerOperationId == operationId
            ? OperationRequestValidationStatus.Valid
            : OperationRequestValidationStatus.Conflict;
    }
}
