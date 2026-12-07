using System.Collections.Concurrent;
using Aegis.Application.Abstractions.Messaging;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.SecureFiles;
using Aegis.Infrastructure.Messaging.WebView2;
using Aegis.Infrastructure.SecureFiles;

namespace Aegis.Infrastructure.Messaging;

public sealed class ProtectedAttachmentExchangeStore : IProtectedAttachmentExchangeStore, IProtectedPackageHandoff
{
    public static readonly TimeSpan Retention = TimeSpan.FromHours(24);
    private readonly string _root;
    private readonly IExternalLinkPolicy _linkPolicy;
    private readonly SecurePackageV3Codec _codec;
    private readonly ConcurrentDictionary<string, string> _reservations = new(StringComparer.Ordinal);
    public long MaximumDownloadBytes => SecurePackageV3Codec.MaximumPackageLength;

    public ProtectedAttachmentExchangeStore(string root, IExternalLinkPolicy linkPolicy, SecurePackageV3Codec codec)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        _root = Path.GetFullPath(root);
        _linkPolicy = linkPolicy;
        _codec = codec;
    }

    public async Task<ProtectedDownloadReservationResult> ReserveInboundAsync(
        Uri sourceUri, string suggestedFileName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sourceUri);
        if (!_linkPolicy.Evaluate(sourceUri).IsAllowedInternally ||
            !string.Equals(Path.GetExtension(suggestedFileName), ".aegis", StringComparison.OrdinalIgnoreCase))
            return new(false, FailureReason: "Only internal .aegis downloads may enter the protected exchange cache.");
        await CleanupExpiredAsync(cancellationToken);
        var directory = Path.Combine(_root, "Inbound");
        Directory.CreateDirectory(directory);
        var reservationId = Guid.NewGuid().ToString("N");
        var path = Path.Combine(directory, reservationId + ".aegis");
        _reservations[reservationId] = path;
        return new(true, new(reservationId, path));
    }

    public async Task<CompleteProtectedDownloadResult> CompleteInboundAsync(
        string reservationId, CancellationToken cancellationToken = default)
    {
        if (!_reservations.TryRemove(reservationId, out var path))
            return new(false, FailureReason: "The protected download reservation is unavailable.");
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length is <= 0 or > SecurePackageV3Codec.MaximumPackageLength)
                return await RejectAsync(path, "The protected download size is invalid.");
            byte[]? bytes = null;
            SecurePackageValidationResult validation;
            try
            {
                bytes = await File.ReadAllBytesAsync(path, cancellationToken);
                validation = await _codec.ValidateStructureAsync(new ProtectedPackage(bytes), cancellationToken);
            }
            finally { if (bytes is not null) Array.Clear(bytes); }
            if (!validation.Succeeded || validation.Descriptor is null)
                return await RejectAsync(path, "The downloaded file is not a valid Aegis v3 package.");
            return new(true, new(path, validation.Descriptor));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        { return await RejectAsync(path, "The protected download could not be validated."); }
    }

    public Task AbandonInboundAsync(string reservationId, CancellationToken cancellationToken = default)
    {
        if (_reservations.TryRemove(reservationId, out var path)) Delete(path);
        return Task.CompletedTask;
    }

    public async Task<CompletedProtectedDownload?> GetLatestInboundAsync(
        CancellationToken cancellationToken = default)
    {
        await CleanupExpiredAsync(cancellationToken);
        var directory = Path.Combine(_root, "Inbound");
        if (!Directory.Exists(directory)) return null;

        foreach (var path in Directory.EnumerateFiles(directory, "*.aegis", SearchOption.TopDirectoryOnly)
                     .OrderByDescending(File.GetLastWriteTimeUtc))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_reservations.Values.Contains(path, StringComparer.OrdinalIgnoreCase)) continue;
            try
            {
                var info = new FileInfo(path);
                if (info.Length is <= 0 or > SecurePackageV3Codec.MaximumPackageLength)
                {
                    Delete(path);
                    continue;
                }

                byte[]? bytes = null;
                try
                {
                    bytes = await File.ReadAllBytesAsync(path, cancellationToken);
                    var validation = await _codec.ValidateStructureAsync(new ProtectedPackage(bytes), cancellationToken);
                    if (validation.Succeeded && validation.Descriptor is not null)
                        return new(path, validation.Descriptor);
                }
                finally { if (bytes is not null) Array.Clear(bytes); }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) { }

            Delete(path);
        }

        return null;
    }

    public async Task<ProtectedPackageHandoffResult> SendAsync(
        ProtectedPackage package, CancellationToken cancellationToken = default)
    {
        var validation = await _codec.ValidateStructureAsync(package, cancellationToken);
        if (!validation.Succeeded)
            return new(false, FailureReason: "Only a valid Aegis v3 ciphertext package may be staged.");
        await CleanupExpiredAsync(cancellationToken);
        var directory = Path.Combine(_root, "Outbound");
        Directory.CreateDirectory(directory);
        var id = Guid.NewGuid().ToString("N");
        var finalPath = Path.Combine(directory, id + ".aegis");
        var temporaryPath = finalPath + ".partial";
        try
        {
            await File.WriteAllBytesAsync(temporaryPath, package.Content, cancellationToken);
            File.Move(temporaryPath, finalPath);
            return new(true, id, RequiresUserDeliveryConfirmation: true, StagedPath: finalPath);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            Delete(temporaryPath);
            return new(false, FailureReason: "The protected ciphertext could not be staged for Element.");
        }
    }

    public Task CleanupExpiredAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!Directory.Exists(_root)) return Task.CompletedTask;
        var cutoff = DateTime.UtcNow - Retention;
        foreach (var path in Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories))
        {
            cancellationToken.ThrowIfCancellationRequested();
            try { if (File.GetLastWriteTimeUtc(path) < cutoff) File.Delete(path); }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) { }
        }
        return Task.CompletedTask;
    }

    public Task ClearAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _reservations.Clear();
        if (Directory.Exists(_root))
        {
            foreach (var path in Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories))
            {
                cancellationToken.ThrowIfCancellationRequested();
                Delete(path);
            }
        }
        return Task.CompletedTask;
    }

    private static Task<CompleteProtectedDownloadResult> RejectAsync(string path, string reason)
    { Delete(path); return Task.FromResult(new CompleteProtectedDownloadResult(false, FailureReason: reason)); }
    private static void Delete(string path) { try { if (File.Exists(path)) File.Delete(path); } catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) { } }
}
