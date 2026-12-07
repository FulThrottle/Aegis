using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.Messaging;
using Aegis.Domain.Messaging;
using Aegis.Infrastructure.Cryptography;
using Aegis.Infrastructure.Cryptography.Recipients;

namespace Aegis.Infrastructure.Messaging;

public sealed class LocalRecipientProfileProvider : ILocalRecipientProfileProvider
{
    private const int FormatVersion = 1;
    private static readonly byte[] Entropy = "Aegis.LocalRecipientProfile.v1"u8.ToArray();
    private readonly string _path;
    private readonly IProtectedActionGate _protectedActionGate;
    private readonly IRecipientCertificateProvider _certificateProvider;
    private readonly object _sync = new();
    private LocalRecipientProfile? _profile;
    private bool _unavailable;

    public LocalRecipientProfileProvider(
        string path,
        IProtectedActionGate protectedActionGate,
        IRecipientCertificateProvider certificateProvider)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        _path = Path.GetFullPath(path);
        _protectedActionGate = protectedActionGate;
        _certificateProvider = certificateProvider;
        Load();
    }

    public Task<LocalRecipientProfileResult> GetAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            if (_unavailable) return Task.FromResult(Failure(LocalRecipientProfileStatus.PersistenceUnavailable, "Protected local recipient profile could not be loaded."));
            return Task.FromResult(_profile is null
                ? Failure(LocalRecipientProfileStatus.NotConfigured, "Local recipient profile is not configured.")
                : new LocalRecipientProfileResult(LocalRecipientProfileStatus.Succeeded, _profile));
        }
    }

    public async Task<LocalRecipientProfileResult> ConfigureAsync(
        RecipientId recipientId,
        RecipientKeyId recipientKeyId,
        CancellationToken cancellationToken = default)
    {
        var gate = await _protectedActionGate.AuthenticateForProtectedActionAsync(
            new ProtectedActionRequest("Authenticate before configuring the local recipient identity."), cancellationToken);
        if (!gate.Succeeded) return Failure(LocalRecipientProfileStatus.AccessDenied, gate.FailureReason ?? "Local profile configuration was denied.");

        using var certificate = _certificateProvider.FindPrivateCertificate(recipientKeyId);
        if (certificate is null) return Failure(LocalRecipientProfileStatus.CertificateNotFound, "A valid local certificate with a private key was not found.");
        using var rsa = certificate.GetRSAPrivateKey();
        if (rsa is null || rsa.KeySize < 2048) return Failure(LocalRecipientProfileStatus.InvalidCertificate, "Local certificate must contain an RSA private key of at least 2048 bits.");
        var actualKeyId = new RecipientKeyId(Normalize(certificate.Thumbprint));
        if (!string.Equals(actualKeyId.Value, Normalize(recipientKeyId.Value), StringComparison.Ordinal))
            return Failure(LocalRecipientProfileStatus.InvalidCertificate, "Local certificate thumbprint does not match the requested key identifier.");

        lock (_sync)
        {
            if (_unavailable) return Failure(LocalRecipientProfileStatus.PersistenceUnavailable, "Protected local recipient profile is unavailable.");
            var candidate = new LocalRecipientProfile(recipientId, actualKeyId);
            if (!TryPersist(candidate)) return Failure(LocalRecipientProfileStatus.PersistenceUnavailable, "Protected local recipient profile could not be persisted.");
            _profile = candidate;
            return new LocalRecipientProfileResult(LocalRecipientProfileStatus.Succeeded, candidate);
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
                var model = JsonSerializer.Deserialize<Model>(plaintext);
                if (model is null || model.FormatVersion != FormatVersion) throw new InvalidDataException();
                _profile = new LocalRecipientProfile(new RecipientId(model.RecipientId), new RecipientKeyId(model.RecipientKeyId));
            }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or CryptographicException or JsonException or InvalidDataException or ArgumentException)
        { _profile = null; _unavailable = true; }
    }

    private bool TryPersist(LocalRecipientProfile profile)
    {
        byte[]? plaintext = null;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            plaintext = JsonSerializer.SerializeToUtf8Bytes(new Model(FormatVersion, profile.RecipientId.Value, profile.RecipientKeyId.Value));
            var protectedBytes = ProtectedKeyMaterialProtector.CurrentUserDataProtection.Protect(plaintext, Entropy);
            var temporary = _path + ".tmp";
            File.WriteAllBytes(temporary, protectedBytes);
            File.Move(temporary, _path, overwrite: true);
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or CryptographicException) { return false; }
        finally { if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext); }
    }

    private static string Normalize(string value) => new string(value.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
    private static LocalRecipientProfileResult Failure(LocalRecipientProfileStatus status, string reason) => new(status, FailureReason: reason);
    private sealed record Model(int FormatVersion, string RecipientId, string RecipientKeyId);
}
