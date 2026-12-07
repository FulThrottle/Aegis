using System.Text.Json;
using Aegis.Kms.Api.Contracts;

namespace Aegis.Kms.Tests;

[TestClass]
public sealed class ContractManifestTests
{
    [TestMethod]
    public void Manifest_matches_server_version_headers_and_routes()
    {
        using var document = LoadManifest();
        var root = document.RootElement;

        Assert.AreEqual(KmsApiRoutes.ApiVersion, root.GetProperty("apiVersion").GetString());
        Assert.AreEqual(KmsApiRoutes.BasePath, root.GetProperty("basePath").GetString());
        Assert.AreEqual(KmsApiRoutes.CorrelationHeader, root.GetProperty("correlationHeader").GetString());
        Assert.AreEqual(KmsApiRoutes.IdempotencyHeader, root.GetProperty("idempotencyHeader").GetString());

        var routes = root.GetProperty("operations")
            .EnumerateArray()
            .Select(operation => KmsApiRoutes.BasePath + operation.GetProperty("path").GetString())
            .ToHashSet(StringComparer.Ordinal);

        CollectionAssert.AreEquivalent(new[]
        {
            KmsApiRoutes.EnrollRecipient,
            KmsApiRoutes.Activate,
            KmsApiRoutes.RefreshSession,
            KmsApiRoutes.BeginRegistration,
            KmsApiRoutes.CompleteRegistration,
            KmsApiRoutes.ConfirmDelivery,
            KmsApiRoutes.ReportDeliveryFailure,
            KmsApiRoutes.AuthorizeOpen,
            KmsApiRoutes.RetryRelease,
            KmsApiRoutes.RevokeDocument,
            KmsApiRoutes.DocumentStatus,
            KmsApiRoutes.Live,
            KmsApiRoutes.Ready
        }, routes.ToArray());
    }

    [TestMethod]
    public void Wire_requests_use_web_json_names_and_uuid_operation_id()
    {
        var operationId = Guid.Parse("7eac7854-4ad3-4693-a9c4-23f8f0f104cc");
        var request = new AuthorizeOpenRequest(
            "document", "grant", "package-digest", "policy-digest", "registration-digest", operationId);

        var json = JsonSerializer.Serialize(request, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        using var document = JsonDocument.Parse(json);

        Assert.AreEqual("document", document.RootElement.GetProperty("documentId").GetString());
        Assert.AreEqual(operationId, document.RootElement.GetProperty("operationId").GetGuid());
        Assert.IsFalse(document.RootElement.TryGetProperty("DocumentId", out _));
    }

    [TestMethod]
    public void Safe_error_has_code_and_retryability_without_diagnostics()
    {
        var envelope = new KmsApiEnvelope<object>(
            KmsApiRoutes.ApiVersion,
            "failed",
            null,
            new KmsApiError("service_not_ready", true),
            DateTimeOffset.UnixEpoch,
            "correlation");

        var json = JsonSerializer.Serialize(envelope, new JsonSerializerOptions(JsonSerializerDefaults.Web));

        StringAssert.Contains(json, "service_not_ready");
        Assert.IsFalse(json.Contains("exception", StringComparison.OrdinalIgnoreCase));
        Assert.IsFalse(json.Contains("stack", StringComparison.OrdinalIgnoreCase));
        Assert.IsFalse(json.Contains("details", StringComparison.OrdinalIgnoreCase));
    }

    private static JsonDocument LoadManifest() =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Contracts", "kms-wire-contract.json")));
}
