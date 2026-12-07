using System.Security.Cryptography;
using System.Text.Json;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Messaging;

namespace Aegis.Infrastructure.Cryptography.Recipients;

public sealed class DpapiRecipientCertificateTrustStore : IRecipientCertificateTrustStore
{
    private const int FormatVersion = 1;
    private static readonly byte[] Entropy = "Aegis.RecipientCertificateTrustStore.v1"u8.ToArray();
    private readonly object _sync = new();
    private readonly string _path;
    private Dictionary<string, StoredEntry> _entries = new(StringComparer.Ordinal);
    private string? _loadFailure;

    public DpapiRecipientCertificateTrustStore(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        _path = Path.GetFullPath(path);
        Load();
    }

    public RecipientCertificateTrustResult Evaluate(RecipientId recipientId, RecipientKeyId keyId)
    {
        lock (_sync)
        {
            if (_loadFailure is not null) return Unavailable(recipientId, keyId);
            if (!_entries.TryGetValue(recipientId.Value, out var entry))
                return Result(RecipientCertificateTrustStatus.NotEnrolled, recipientId, keyId, "Recipient certificate is not enrolled.");
            if (!string.Equals(entry.KeyId, keyId.Value, StringComparison.OrdinalIgnoreCase))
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
            if (_loadFailure is not null) return Unavailable(recipientId, keyId);
            if (_entries.TryGetValue(recipientId.Value, out var existing))
            {
                if (!string.Equals(existing.KeyId, keyId.Value, StringComparison.OrdinalIgnoreCase))
                    return Result(RecipientCertificateTrustStatus.ConflictingEnrollment, recipientId, keyId,
                        "Recipient already has a different pinned certificate.");
                if (existing.Revoked)
                    return Result(RecipientCertificateTrustStatus.Revoked, recipientId, keyId,
                        "A revoked enrollment cannot be silently reactivated.");
                return Result(RecipientCertificateTrustStatus.Trusted, recipientId, keyId);
            }

            _entries[recipientId.Value] = new StoredEntry(keyId.Value, false);
            if (!TryPersist(out var reason))
            {
                _entries.Remove(recipientId.Value);
                return Result(RecipientCertificateTrustStatus.PersistenceUnavailable, recipientId, keyId, reason);
            }
            return Result(RecipientCertificateTrustStatus.Trusted, recipientId, keyId);
        }
    }

    public RecipientCertificateTrustResult Revoke(RecipientId recipientId, RecipientKeyId keyId)
    {
        lock (_sync)
        {
            if (_loadFailure is not null) return Unavailable(recipientId, keyId);
            if (!_entries.TryGetValue(recipientId.Value, out var existing))
                return Result(RecipientCertificateTrustStatus.NotEnrolled, recipientId, keyId, "Recipient certificate is not enrolled.");
            if (!string.Equals(existing.KeyId, keyId.Value, StringComparison.OrdinalIgnoreCase))
                return Result(RecipientCertificateTrustStatus.ConflictingEnrollment, recipientId, keyId,
                    "Certificate does not match the pinned recipient key.");
            if (existing.Revoked)
                return Result(RecipientCertificateTrustStatus.Revoked, recipientId, keyId, "Recipient certificate is revoked.");

            _entries[recipientId.Value] = existing with { Revoked = true };
            if (!TryPersist(out var reason))
            {
                _entries[recipientId.Value] = existing;
                return Result(RecipientCertificateTrustStatus.PersistenceUnavailable, recipientId, keyId, reason);
            }
            return Result(RecipientCertificateTrustStatus.Revoked, recipientId, keyId, "Recipient certificate is revoked.");
        }
    }

    private void Load()
    {
        if (!File.Exists(_path)) return;
        try
        {
            var protectedBytes = File.ReadAllBytes(_path);
            var plaintext = ProtectedKeyMaterialProtector.CurrentUserDataProtection.Unprotect(protectedBytes, Entropy);
            try
            {
                var model = JsonSerializer.Deserialize<StoreModel>(plaintext);
                if (model is null || model.FormatVersion != FormatVersion || model.Entries is null)
                    throw new InvalidDataException("Trust store format is unsupported.");
                foreach (var entry in model.Entries)
                {
                    _ = new RecipientId(entry.RecipientId);
                    _ = new RecipientKeyId(entry.KeyId);
                }
                _entries = model.Entries.ToDictionary(x => x.RecipientId, x => new StoredEntry(x.KeyId, x.Revoked), StringComparer.Ordinal);
            }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or CryptographicException or JsonException or InvalidDataException or ArgumentException)
        {
            _entries.Clear();
            _loadFailure = "Protected recipient trust store could not be loaded.";
        }
    }

    private bool TryPersist(out string? failureReason)
    {
        byte[]? plaintext = null;
        try
        {
            var directory = Path.GetDirectoryName(_path)!;
            Directory.CreateDirectory(directory);
            var model = new StoreModel(FormatVersion,
                _entries.Select(x => new StoreEntry(x.Key, x.Value.KeyId, x.Value.Revoked)).ToArray());
            plaintext = JsonSerializer.SerializeToUtf8Bytes(model);
            var protectedBytes = ProtectedKeyMaterialProtector.CurrentUserDataProtection.Protect(plaintext, Entropy);
            var temporaryPath = _path + ".tmp";
            File.WriteAllBytes(temporaryPath, protectedBytes);
            File.Move(temporaryPath, _path, overwrite: true);
            failureReason = null;
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or CryptographicException)
        {
            failureReason = "Protected recipient trust store could not be persisted.";
            return false;
        }
        finally { if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext); }
    }

    private RecipientCertificateTrustResult Unavailable(RecipientId recipientId, RecipientKeyId keyId) =>
        Result(RecipientCertificateTrustStatus.PersistenceUnavailable, recipientId, keyId, _loadFailure);

    private static RecipientCertificateTrustResult Result(
        RecipientCertificateTrustStatus status, RecipientId recipientId, RecipientKeyId keyId, string? reason = null) =>
        new(status, recipientId, keyId, reason);

    private sealed record StoredEntry(string KeyId, bool Revoked);
    private sealed record StoreModel(int FormatVersion, StoreEntry[] Entries);
    private sealed record StoreEntry(string RecipientId, string KeyId, bool Revoked);
}
