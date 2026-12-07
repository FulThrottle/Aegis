using System.Xml.Linq;

namespace Aegis.Tests.Architecture;

[TestClass]
public sealed class ForbiddenReferenceTests
{
    [TestMethod]
    public void PresentationProject_DoesNotReferenceCryptorWinUiDll()
    {
        var projectPath = ArchitectureTestFiles.ProjectPath("Aegis.Presentation", "Aegis.Presentation.csproj");

        Assert.IsFalse(
            ContainsReference(projectPath, "CryptorWinUIDLL"),
            "Aegis.Presentation must not reference CryptorWinUIDLL.");
    }

    [TestMethod]
    public void AppProject_DoesNotReferenceCryptorWinUiDllDirectly()
    {
        var projectPath = ArchitectureTestFiles.ProjectPath("Aegis.App", "Aegis.App.csproj");

        Assert.IsFalse(
            ContainsReference(projectPath, "CryptorWinUIDLL"),
            "Aegis.App must not reference CryptorWinUIDLL directly.");
    }

    [TestMethod]
    public void OnlyInfrastructureProject_ContainsCryptorWinUiDllReference()
    {
        var projectsWithReference = ArchitectureTestFiles.ProjectFiles()
            .Where(project => ContainsReference(project, "CryptorWinUIDLL"))
            .Select(Path.GetFileName)
            .ToArray();

        CollectionAssert.AreEquivalent(
            new[] { "Aegis.Infrastructure.csproj" },
            projectsWithReference);
    }

    [TestMethod]
    public void OnlyInfrastructureSource_UsesCryptorWinUiDllNamespace()
    {
        var forbiddenUsing = "using " + "CryptorWinUIDLL";

        var sourceFilesOutsideInfrastructure = ArchitectureTestFiles
            .SourceFiles("Aegis.App", "Aegis.Application", "Aegis.Domain", "Aegis.Presentation", "Aegis.Tests")
            .Where(file => ArchitectureTestFiles.Read(file).Contains(forbiddenUsing, StringComparison.Ordinal))
            .ToArray();

        Assert.HasCount(
            0,
            sourceFilesOutsideInfrastructure,
            "Only Aegis.Infrastructure source may use the CryptorWinUIDLL namespace.");
    }

    [TestMethod]
    public void DomainProject_DoesNotReferenceWebView2PackagesOrTypes()
    {
        AssertProjectAndSourceDoNotContain("Aegis.Domain", "Aegis.Domain.csproj", "WebView2");
    }

    [TestMethod]
    public void ApplicationProject_DoesNotReferenceWebView2PackagesOrTypes()
    {
        AssertProjectAndSourceDoNotContain("Aegis.Application", "Aegis.Application.csproj", "WebView2");
    }

    [TestMethod]
    public void PresentationSource_DoesNotUseSystemSecurityCryptographyDirectly()
    {
        var presentationCryptoUsages = ArchitectureTestFiles
            .SourceFiles("Aegis.Presentation")
            .Where(file => ArchitectureTestFiles.Read(file).Contains("System.Security.Cryptography", StringComparison.Ordinal))
            .ToArray();

        Assert.HasCount(
            0,
            presentationCryptoUsages,
            "Aegis.Presentation must not use System.Security.Cryptography directly.");
    }

    [TestMethod]
    public void ApplicationSource_DefinesCryptoContractsWithoutImplementingPrimitives()
    {
        var applicationCryptoUsages = ArchitectureTestFiles
            .SourceFiles("Aegis.Application")
            .Where(file => ArchitectureTestFiles.Read(file).Contains("System.Security.Cryptography", StringComparison.Ordinal))
            .ToArray();

        Assert.HasCount(
            0,
            applicationCryptoUsages,
            "Aegis.Application may define recipient key-envelope contracts but cryptographic implementations belong in Infrastructure.");
    }

    [TestMethod]
    public void PresentationSource_DoesNotReferenceLowLevelSecureFilePortsOrReleaseMaterial()
    {
        var forbiddenTerms = new[]
        {
            "IKmsPolicyClient",
            "ISecurePackageV3Codec",
            "ISecurePackageOpener",
            "ReleaseMaterial",
            "ReleaseMaterial.Content"
        };

        var violations = ArchitectureTestFiles
            .SourceFiles("Aegis.Presentation")
            .Where(file => forbiddenTerms.Any(term =>
                ArchitectureTestFiles.Read(file).Contains(term, StringComparison.Ordinal)))
            .ToArray();

        Assert.HasCount(
            0,
            violations,
            "Presentation must use workflow-level secure-file results and must not handle KMS, device signing, package codec, or release material directly.");
    }

    [TestMethod]
    public void ApplicationSource_DoesNotImplementKmsHttpTransport()
    {
        var violations = ArchitectureTestFiles
            .SourceFiles("Aegis.Application")
            .Where(file => ArchitectureTestFiles.Read(file).Contains("System.Net.Http", StringComparison.Ordinal))
            .ToArray();

        Assert.HasCount(0, violations, "KMS HTTP transport belongs in Infrastructure, not Application.");
    }


    private static bool ContainsReference(string projectPath, string referenceName)
    {
        var project = XDocument.Load(projectPath);

        return project
            .Descendants("Reference")
            .Any(reference => string.Equals(
                reference.Attribute("Include")?.Value,
                referenceName,
                StringComparison.OrdinalIgnoreCase));
    }

    private static void AssertProjectAndSourceDoNotContain(
        string projectDirectoryName,
        string projectFileName,
        string forbiddenText)
    {
        var files = ArchitectureTestFiles
            .SourceFiles(projectDirectoryName)
            .Append(ArchitectureTestFiles.ProjectPath(projectDirectoryName, projectFileName))
            .Where(file => ArchitectureTestFiles.Read(file).Contains(forbiddenText, StringComparison.OrdinalIgnoreCase))
            .ToArray();

        Assert.HasCount(0, files, $"{projectDirectoryName} must not contain {forbiddenText} references.");
    }
}
