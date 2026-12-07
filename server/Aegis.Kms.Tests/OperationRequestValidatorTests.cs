using Aegis.Kms.Api.Contracts;
using Aegis.Kms.Api.Infrastructure;
using Microsoft.AspNetCore.Http;

namespace Aegis.Kms.Tests;

[TestClass]
public sealed class OperationRequestValidatorTests
{
    [TestMethod]
    public void Matching_body_and_header_operation_id_is_valid()
    {
        var operationId = Guid.NewGuid();
        var context = ContextWithHeader(operationId.ToString());

        Assert.AreEqual(OperationRequestValidationStatus.Valid,
            OperationRequestValidator.Validate(context, operationId));
    }

    [TestMethod]
    public void Missing_or_empty_operation_id_is_invalid()
    {
        Assert.AreEqual(OperationRequestValidationStatus.Invalid,
            OperationRequestValidator.Validate(new DefaultHttpContext(), Guid.NewGuid()));
        Assert.AreEqual(OperationRequestValidationStatus.Invalid,
            OperationRequestValidator.Validate(ContextWithHeader(Guid.NewGuid().ToString()), Guid.Empty));
    }

    [TestMethod]
    public void Different_body_and_header_operation_ids_conflict()
    {
        var context = ContextWithHeader(Guid.NewGuid().ToString());

        Assert.AreEqual(OperationRequestValidationStatus.Conflict,
            OperationRequestValidator.Validate(context, Guid.NewGuid()));
    }

    private static DefaultHttpContext ContextWithHeader(string value)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers[KmsApiRoutes.IdempotencyHeader] = value;
        return context;
    }
}
