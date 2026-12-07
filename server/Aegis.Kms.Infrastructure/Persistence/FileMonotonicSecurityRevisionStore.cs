using System.Globalization;
using Aegis.Kms.Application.Policies;

namespace Aegis.Kms.Infrastructure.Persistence;

public sealed class FileMonotonicSecurityRevisionStore(string path) : IMonotonicSecurityRevisionStore
{
    public async ValueTask<long?> ReadAsync(CancellationToken cancellationToken = default)
    {
        if (!File.Exists(path))
        {
            return null;
        }

        var content = await File.ReadAllTextAsync(path, cancellationToken);
        return long.TryParse(content, NumberStyles.None, CultureInfo.InvariantCulture, out var revision)
            ? revision
            : null;
    }

    public async ValueTask WriteAsync(long revision, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(revision);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temporaryPath = path + ".new";
        await File.WriteAllTextAsync(
            temporaryPath,
            revision.ToString(CultureInfo.InvariantCulture),
            cancellationToken);
        File.Move(temporaryPath, path, overwrite: true);
    }
}
