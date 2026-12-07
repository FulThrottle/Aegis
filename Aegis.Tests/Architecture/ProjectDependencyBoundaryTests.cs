using System.Xml.Linq;

namespace Aegis.Tests.Architecture;

[TestClass]
public sealed class ProjectDependencyBoundaryTests
{
    [TestMethod]
    public void DomainProject_HasNoProjectReferences()
    {
        var references = ArchitectureTestFiles.GetProjectReferences("Aegis.Domain", "Aegis.Domain.csproj");

        Assert.HasCount(0, references);
    }

    [TestMethod]
    public void ApplicationProject_ReferencesOnlyDomain()
    {
        var references = ArchitectureTestFiles.GetProjectReferences("Aegis.Application", "Aegis.Application.csproj");

        CollectionAssert.AreEquivalent(
            new[] { "Aegis.Domain.csproj" },
            references.Select(Path.GetFileName).ToArray());
    }

    [TestMethod]
    public void PresentationProject_DoesNotReferenceInfrastructure()
    {
        var references = ArchitectureTestFiles.GetProjectReferences("Aegis.Presentation", "Aegis.Presentation.csproj");

        Assert.IsFalse(
            references.Any(reference => reference.Contains("Aegis.Infrastructure", StringComparison.OrdinalIgnoreCase)),
            "Aegis.Presentation must not reference Aegis.Infrastructure.");
    }
}

internal static class ArchitectureTestFiles
{
    public static string RepositoryRoot { get; } = FindRepositoryRoot();

    public static string ProjectPath(string projectDirectoryName, string projectFileName) =>
        Path.Combine(RepositoryRoot, projectDirectoryName, projectFileName);

    public static IReadOnlyList<string> GetProjectReferences(string projectDirectoryName, string projectFileName)
    {
        var projectPath = ProjectPath(projectDirectoryName, projectFileName);
        var project = XDocument.Load(projectPath);

        return project
            .Descendants("ProjectReference")
            .Select(element => element.Attribute("Include")?.Value)
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Cast<string>()
            .ToArray();
    }

    public static IReadOnlyList<string> SourceFiles(params string[] roots)
    {
        return roots
            .Select(root => Path.Combine(RepositoryRoot, root))
            .Where(Directory.Exists)
            .SelectMany(root => Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories))
            .Where(IsSourceFile)
            .ToArray();
    }

    public static IReadOnlyList<string> ProjectFiles()
    {
        return Directory
            .EnumerateFiles(RepositoryRoot, "*.csproj", SearchOption.AllDirectories)
            .Where(IsSourceFile)
            .ToArray();
    }

    public static string Read(string path) => File.ReadAllText(path);

    private static bool IsSourceFile(string path)
    {
        var relative = Path.GetRelativePath(RepositoryRoot, path);
        var segments = relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        return !segments.Any(segment =>
            segment.Equals("bin", StringComparison.OrdinalIgnoreCase)
            || segment.Equals("obj", StringComparison.OrdinalIgnoreCase)
            || segment.Equals(".vs", StringComparison.OrdinalIgnoreCase));
    }

    private static string FindRepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);

        while (directory is not null)
        {
            if (File.Exists(Path.Combine(directory.FullName, "Aegis.sln")))
            {
                return directory.FullName;
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException("Could not locate Aegis repository root.");
    }
}
