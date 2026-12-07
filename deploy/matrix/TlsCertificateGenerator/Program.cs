using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

const string caSubject = "CN=Aegis Development Root CA";
const string serverSubject = "CN=cryptor.zt";

var outputDirectory = Path.GetFullPath(
    Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "tls"));
Directory.CreateDirectory(outputDirectory);

RemoveDevelopmentCertificates(StoreName.My, caSubject, serverSubject);
RemoveDevelopmentCertificates(StoreName.Root, caSubject);

using var caKey = RSA.Create(3072);
var caRequest = new CertificateRequest(caSubject, caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
    X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature,
    true));
caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));

var now = DateTimeOffset.UtcNow;
using var ca = caRequest.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(5));

using var serverKey = RSA.Create(3072);
var serverRequest = new CertificateRequest(serverSubject, serverKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
serverRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
serverRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
    X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
    true));
serverRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
    new OidCollection { new("1.3.6.1.5.5.7.3.1") },
    true));
var san = new SubjectAlternativeNameBuilder();
san.AddDnsName("cryptor.zt");
san.AddIpAddress(IPAddress.Parse("10.141.55.10"));
serverRequest.CertificateExtensions.Add(san.Build());

var serial = RandomNumberGenerator.GetBytes(16);
using var issuedServer = serverRequest.Create(ca, now.AddMinutes(-5), now.AddYears(2), serial);
using var server = issuedServer.CopyWithPrivateKey(serverKey);

File.WriteAllText(Path.Combine(outputDirectory, "aegis-development-ca.crt"), ca.ExportCertificatePem());
File.WriteAllText(
    Path.Combine(outputDirectory, "cryptor.zt.crt"),
    server.ExportCertificatePem() + Environment.NewLine + ca.ExportCertificatePem() + Environment.NewLine);
File.WriteAllText(Path.Combine(outputDirectory, "cryptor.zt.key"), serverKey.ExportPkcs8PrivateKeyPem());

AddCertificate(StoreName.My, ca);
AddCertificate(StoreName.My, server);
AddCertificate(StoreName.Root, new X509Certificate2(ca.Export(X509ContentType.Cert)));

Console.WriteLine($"CA_THUMBPRINT={ca.Thumbprint}");
Console.WriteLine($"SERVER_THUMBPRINT={server.Thumbprint}");

static void AddCertificate(StoreName storeName, X509Certificate2 certificate)
{
    using var store = new X509Store(storeName, StoreLocation.CurrentUser);
    store.Open(OpenFlags.ReadWrite);
    store.Add(certificate);
}

static void RemoveDevelopmentCertificates(StoreName storeName, params string[] subjects)
{
    using var store = new X509Store(storeName, StoreLocation.CurrentUser);
    store.Open(OpenFlags.ReadWrite);
    foreach (var certificate in store.Certificates.Cast<X509Certificate2>()
                 .Where(certificate => subjects.Contains(certificate.Subject, StringComparer.Ordinal)))
    {
        store.Remove(certificate);
        certificate.Dispose();
    }
}
