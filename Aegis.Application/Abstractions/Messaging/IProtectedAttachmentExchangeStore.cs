using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.SecureFiles;

namespace Aegis.Application.Abstractions.Messaging;

public sealed record ProtectedDownloadReservation(
    string ReservationId,
    string DestinationPath);

public sealed record ProtectedDownloadReservationResult(
    bool Succeeded,
    ProtectedDownloadReservation? Reservation = null,
    string? FailureReason = null);

public sealed record CompletedProtectedDownload(
    string CachedPath,
    SecurePackageDescriptor Descriptor);

public sealed record CompleteProtectedDownloadResult(
    bool Succeeded,
    CompletedProtectedDownload? Download = null,
    string? FailureReason = null);

public interface IProtectedAttachmentExchangeStore
{
    long MaximumDownloadBytes { get; }

    Task<ProtectedDownloadReservationResult> ReserveInboundAsync(
        Uri sourceUri,
        string suggestedFileName,
        CancellationToken cancellationToken = default);

    Task<CompleteProtectedDownloadResult> CompleteInboundAsync(
        string reservationId,
        CancellationToken cancellationToken = default);

    Task<CompletedProtectedDownload?> GetLatestInboundAsync(
        CancellationToken cancellationToken = default);

    Task AbandonInboundAsync(string reservationId, CancellationToken cancellationToken = default);

    Task CleanupExpiredAsync(CancellationToken cancellationToken = default);

    Task ClearAsync(CancellationToken cancellationToken = default);
}
