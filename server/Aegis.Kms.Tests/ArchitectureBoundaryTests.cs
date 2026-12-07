using System.Xml.Linq;

namespace Aegis.Kms.Tests;

[TestClass]
public sealed class ArchitectureBoundaryTests
{
    [TestMethod]
    public void Server_project_references_follow_layering_rules()
    {
        var serverRoot = FindServerRoot();

        CollectionAssert.AreEqual(Array.Empty<string>(), References(serverRoot, "Aegis.Kms.Domain"));
        CollectionAssert.AreEqual(
            new[] { "Aegis.Kms.Domain" },
            References(serverRoot, "Aegis.Kms.Application"));
        CollectionAssert.AreEquivalent(
            new[] { "Aegis.Kms.Application", "Aegis.Kms.Domain" },
            References(serverRoot, "Aegis.Kms.Infrastructure"));
        CollectionAssert.AreEquivalent(
            new[] { "Aegis.Kms.Application", "Aegis.Kms.Infrastructure" },
            References(serverRoot, "Aegis.Kms.Api"));
    }

    [TestMethod]
    public void Desktop_solution_does_not_reference_server_projects()
    {
        var serverRoot = FindServerRoot();
        var repositoryRoot = Directory.GetParent(serverRoot)!.FullName;
        var desktopSolution = File.ReadAllText(Path.Combine(repositoryRoot, "Aegis.sln"));

        Assert.IsFalse(desktopSolution.Contains("Aegis.Kms", StringComparison.Ordinal));
    }

    [TestMethod]
    public void Server_application_has_no_low_level_crypto_and_provider_has_no_embedded_private_key()
    {
        var serverRoot = FindServerRoot();
        var applicationSource = string.Join('\n', Directory.GetFiles(
                Path.Combine(serverRoot, "Aegis.Kms.Application"), "*.cs", SearchOption.AllDirectories)
            .Select(File.ReadAllText));
        var providerSource = File.ReadAllText(Path.Combine(
            serverRoot, "Aegis.Kms.Infrastructure", "Keys", "DevelopmentRsaOaepKeyProvider.cs"));

        Assert.IsFalse(applicationSource.Contains("System.Security.Cryptography", StringComparison.Ordinal));
        Assert.IsFalse(providerSource.Contains("BEGIN PRIVATE KEY", StringComparison.Ordinal));
        Assert.IsFalse(providerSource.Contains("ILogger", StringComparison.Ordinal));
    }

    private static string[] References(string root, string projectName)
    {
        var project = XDocument.Load(Path.Combine(root, projectName, projectName + ".csproj"));
        return project.Descendants("ProjectReference")
            .Select(reference => Path.GetFileNameWithoutExtension(reference.Attribute("Include")!.Value))
            .OrderBy(value => value, StringComparer.Ordinal)
            .ToArray();
    }

    private static string FindServerRoot()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        while (current is not null)
        {
            var candidate = Path.Combine(current.FullName, "server", "Aegis.Kms.slnx");
            if (File.Exists(candidate))
            {
                return Path.GetDirectoryName(candidate)!;
            }

            current = current.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate the server workspace.");
    }
}
