using System.Reflection;
using System.Text.Json;
using Aegis.Application.Abstractions.SecureFiles;

namespace Aegis.Tests.Application.SecureFiles;

[TestClass]
public sealed class KmsWireContractCompatibilityTests
{
    [TestMethod]
    public void Manifest_bindings_match_client_application_contracts()
    {
        using var document = JsonDocument.Parse(File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory, "Contracts", "kms-wire-contract.json")));
        var bindings = document.RootElement.GetProperty("clientBindings");
        var applicationTypes = typeof(IKmsPolicyClient).Assembly.GetTypes()
            .Select(type => type.Name)
            .ToHashSet(StringComparer.Ordinal);

        foreach (var binding in bindings.EnumerateObject())
        {
            CollectionAssert.Contains(applicationTypes.ToArray(), binding.Value.GetString()!,
                $"Client binding '{binding.Name}' references a missing Application contract.");
        }
    }

    [TestMethod]
    public void Every_client_mutation_contract_carries_operation_id()
    {
        var requestTypes = new[]
        {
            typeof(BeginProtectedDocumentRegistrationRequest),
            typeof(RegisterProtectedDocumentRequest),
            typeof(ConfirmProtectedDeliveryRequest),
            typeof(AuthorizeOpenRequest),
            typeof(RevokeProtectedDocumentRequest)
        };

        foreach (var requestType in requestTypes)
        {
            var property = requestType.GetProperty("OperationId", BindingFlags.Instance | BindingFlags.Public);
            Assert.IsNotNull(property, $"{requestType.Name} must carry OperationId.");
            Assert.AreEqual("OperationId", property.PropertyType.Name);
        }
    }
}
