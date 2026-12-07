using Aegis.Kms.Api.Contracts;

namespace Aegis.Kms.Api.Infrastructure;

public sealed class CorrelationIdMiddleware(RequestDelegate next)
{
    public const string ItemKey = "Aegis.Kms.CorrelationId";

    public async Task InvokeAsync(HttpContext context)
    {
        var supplied = context.Request.Headers[KmsApiRoutes.CorrelationHeader].ToString();
        var correlationId = IsSafe(supplied) ? supplied : Guid.NewGuid().ToString("N");
        context.Items[ItemKey] = correlationId;
        context.Response.Headers[KmsApiRoutes.CorrelationHeader] = correlationId;
        await next(context);
    }

    private static bool IsSafe(string value) =>
        value.Length is > 0 and <= 64 && value.All(character => character is >= (char)0x21 and <= (char)0x7E);
}
