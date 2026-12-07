using System.Security.Cryptography.X509Certificates;
using Aegis.Domain.Messaging;

namespace Aegis.Infrastructure.Cryptography.Recipients;

public interface IRecipientCertificateProvider
{
    X509Certificate2? FindPublicCertificate(RecipientKeyId keyId);
    X509Certificate2? FindPrivateCertificate(RecipientKeyId keyId);
}
