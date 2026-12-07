using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Messaging;

namespace Aegis.Infrastructure.Cryptography.Recipients;

public sealed class InMemoryRecipientCertificateTrustStore : IRecipientCertificateTrustStore
{
    private readonly object _sync = new();
    private readonly Dictionary<RecipientId, Entry> _entries = [];

    public RecipientCertificateTrustResult Evaluate(RecipientId recipientId, RecipientKeyId keyId)
    {
        lock (_sync)
        {
            if (!_entries.TryGetValue(recipientId, out var entry))
                return Result(RecipientCertificateTrustStatus.NotEnrolled, recipientId, keyId, "Recipient certificate is not enrolled.");
            if (entry.KeyId != keyId)
                return Result(RecipientCertificateTrustStatus.ConflictingEnrollment, recipientId, keyId, "Certificate does not match the pinned recipient key.");
            return entry.Revoked
                ? Result(RecipientCertificateTrustStatus.Revoked, recipientId, keyId, "Recipient certificate is revoked.")
                : Result(RecipientCertificateTrustStatus.Trusted, recipientId, keyId);
        }
    }

    public RecipientCertificateTrustResult Enroll(RecipientId recipientId, RecipientKeyId keyId)
    {
        lock (_sync)
        {
            if (_entries.TryGetValue(recipientId, out var existing) && existing.KeyId != keyId)
                return Result(RecipientCertificateTrustStatus.ConflictingEnrollment, recipientId, keyId,
                    "Recipient already has a different pinned certificate. Revoke it before explicit replacement.");
            if (existing is { Revoked: true })
                return Result(RecipientCertificateTrustStatus.Revoked, recipientId, keyId,
                    "A revoked enrollment cannot be silently reactivated.");
            _entries[recipientId] = new Entry(keyId, false);
            return Result(RecipientCertificateTrustStatus.Trusted, recipientId, keyId);
        }
    }

    public RecipientCertificateTrustResult Revoke(RecipientId recipientId, RecipientKeyId keyId)
    {
        lock (_sync)
        {
            if (!_entries.TryGetValue(recipientId, out var existing))
                return Result(RecipientCertificateTrustStatus.NotEnrolled, recipientId, keyId, "Recipient certificate is not enrolled.");
            if (existing.KeyId != keyId)
                return Result(RecipientCertificateTrustStatus.ConflictingEnrollment, recipientId, keyId,
                    "Certificate does not match the pinned recipient key.");
            _entries[recipientId] = existing with { Revoked = true };
            return Result(RecipientCertificateTrustStatus.Revoked, recipientId, keyId, "Recipient certificate is revoked.");
        }
    }

    private static RecipientCertificateTrustResult Result(
        RecipientCertificateTrustStatus status, RecipientId recipientId, RecipientKeyId keyId, string? reason = null) =>
        new(status, recipientId, keyId, reason);

    private sealed record Entry(RecipientKeyId KeyId, bool Revoked);
}
