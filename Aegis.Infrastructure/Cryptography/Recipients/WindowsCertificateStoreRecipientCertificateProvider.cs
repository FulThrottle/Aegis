using System.Security.Cryptography.X509Certificates;
using Aegis.Domain.Messaging;

namespace Aegis.Infrastructure.Cryptography.Recipients;

public sealed class WindowsCertificateStoreRecipientCertificateProvider : IRecipientCertificateProvider
{
    public X509Certificate2? FindPublicCertificate(RecipientKeyId keyId) => Find(keyId, false);

    public X509Certificate2? FindPrivateCertificate(RecipientKeyId keyId) => Find(keyId, true);

    private static X509Certificate2? Find(RecipientKeyId keyId, bool requirePrivateKey)
    {
        var thumbprint = NormalizeThumbprint(keyId.Value);
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var now = DateTimeOffset.UtcNow;
        return store.Certificates
            .Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false)
            .OfType<X509Certificate2>()
            .FirstOrDefault(certificate =>
                (!requirePrivateKey || certificate.HasPrivateKey) &&
                now >= certificate.NotBefore.ToUniversalTime() &&
                now <= certificate.NotAfter.ToUniversalTime());
    }

    private static string NormalizeThumbprint(string value) =>
        new string(value.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
}
