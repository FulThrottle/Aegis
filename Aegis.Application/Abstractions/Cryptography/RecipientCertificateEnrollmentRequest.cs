using Aegis.Domain.Messaging;

namespace Aegis.Application.Abstractions.Cryptography;

public sealed record RecipientCertificateEnrollmentRequest(
    RecipientId RecipientId,
    RecipientKeyId CertificateThumbprint);
