using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Cryptography;

namespace Aegis.Infrastructure.Cryptography.Recipients;

public sealed class RsaOaepRecipientKeyEnvelopeService : IRecipientKeyEnvelopeService
{
    public static AlgorithmName WrappingAlgorithm { get; } = new("RSA-OAEP-256");
    private readonly IRecipientCertificateProvider _certificateProvider;
    private readonly IRecipientCertificateTrustStore _trustStore;

    public RsaOaepRecipientKeyEnvelopeService(
        IRecipientCertificateProvider certificateProvider,
        IRecipientCertificateTrustStore trustStore)
    {
        _certificateProvider = certificateProvider;
        _trustStore = trustStore;
    }

    public Task<RecipientKeyEnvelopeResult> WrapAsync(
        WrapKeyForRecipientRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var trust = _trustStore.Evaluate(request.RecipientId, request.RecipientKeyId);
        if (!trust.IsTrusted)
            return Task.FromResult(TrustFailure(trust));
        using var certificate = _certificateProvider.FindPublicCertificate(request.RecipientKeyId);
        if (certificate is null)
            return Task.FromResult(RecipientKeyEnvelopeResult.Failure(
                RecipientKeyEnvelopeStatus.RecipientKeyNotFound, "Recipient certificate was not found or is not currently valid."));

        using var rsa = certificate.GetRSAPublicKey();
        if (rsa is null || rsa.KeySize < 2048)
            return Task.FromResult(RecipientKeyEnvelopeResult.Failure(
                RecipientKeyEnvelopeStatus.UnsupportedAlgorithm, "Recipient certificate must contain an RSA key of at least 2048 bits."));

        try
        {
            var plaintext = EncodeContext(request);
            var wrapped = rsa.Encrypt(plaintext, RSAEncryptionPadding.OaepSHA256);
            CryptographicOperations.ZeroMemory(plaintext);
            return Task.FromResult(RecipientKeyEnvelopeResult.Wrapped(
                new RecipientKeyEnvelope(request.RecipientId, request.RecipientKeyId, request.DocumentKeyId,
                    WrappingAlgorithm, wrapped)));
        }
        catch (CryptographicException)
        {
            return Task.FromResult(RecipientKeyEnvelopeResult.Failure(
                RecipientKeyEnvelopeStatus.InternalError, "Recipient key wrapping failed."));
        }
    }

    public Task<RecipientKeyEnvelopeResult> UnwrapAsync(
        UnwrapRecipientKeyRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (request.Envelope.WrappingAlgorithm != WrappingAlgorithm ||
            request.Envelope.RecipientId != request.ExpectedRecipientId)
            return Task.FromResult(RecipientKeyEnvelopeResult.Failure(
                RecipientKeyEnvelopeStatus.InvalidEnvelope, "Recipient key envelope metadata is invalid."));
        var trust = _trustStore.Evaluate(request.ExpectedRecipientId, request.Envelope.RecipientKeyId);
        if (!trust.IsTrusted)
            return Task.FromResult(TrustFailure(trust));

        using var certificate = _certificateProvider.FindPrivateCertificate(request.Envelope.RecipientKeyId);
        if (certificate is null)
            return Task.FromResult(RecipientKeyEnvelopeResult.Failure(
                RecipientKeyEnvelopeStatus.RecipientKeyNotFound, "Recipient private certificate was not found or is not currently valid."));
        using var rsa = certificate.GetRSAPrivateKey();
        if (rsa is null)
            return Task.FromResult(RecipientKeyEnvelopeResult.Failure(
                RecipientKeyEnvelopeStatus.RecipientKeyNotFound, "Recipient certificate does not expose an RSA private key."));

        byte[]? plaintext = null;
        try
        {
            plaintext = rsa.Decrypt(request.Envelope.WrappedKeyMaterial, RSAEncryptionPadding.OaepSHA256);
            var context = DecodeContext(plaintext);
            if (context.RecipientId != request.ExpectedRecipientId.Value ||
                context.RecipientKeyId != request.Envelope.RecipientKeyId.Value ||
                context.DocumentKeyId != request.Envelope.DocumentKeyId.Value)
                return Task.FromResult(RecipientKeyEnvelopeResult.Failure(
                    RecipientKeyEnvelopeStatus.AuthenticationFailed, "Wrapped key context authentication failed."));
            var key = context.DocumentKey;
            if (key.Length != 32)
                return Task.FromResult(RecipientKeyEnvelopeResult.Failure(
                    RecipientKeyEnvelopeStatus.InvalidEnvelope, "Unwrapped document key length is invalid."));
            return Task.FromResult(RecipientKeyEnvelopeResult.Unwrapped(key));
        }
        catch (Exception exception) when (exception is CryptographicException or InvalidDataException or EndOfStreamException or DecoderFallbackException)
        {
            return Task.FromResult(RecipientKeyEnvelopeResult.Failure(
                RecipientKeyEnvelopeStatus.AuthenticationFailed, "Recipient key envelope authentication failed."));
        }
        finally
        {
            if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static byte[] EncodeContext(WrapKeyForRecipientRequest request)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);
        writer.Write((byte)1);
        WriteString(writer, request.RecipientId.Value);
        WriteString(writer, request.RecipientKeyId.Value);
        WriteString(writer, request.DocumentKeyId.Value);
        writer.Write(request.DocumentKeyMaterial);
        return stream.ToArray();
    }

    private static RecipientKeyEnvelopeResult TrustFailure(RecipientCertificateTrustResult trust) =>
        RecipientKeyEnvelopeResult.Failure(
            trust.Status == RecipientCertificateTrustStatus.Revoked
                ? RecipientKeyEnvelopeStatus.RecipientKeyRevoked
                : RecipientKeyEnvelopeStatus.RecipientKeyNotTrusted,
            trust.FailureReason);

    private static WrappedContext DecodeContext(byte[] content)
    {
        using var stream = new MemoryStream(content, writable: false);
        using var reader = new BinaryReader(stream, Encoding.UTF8);
        if (reader.ReadByte() != 1) throw new InvalidDataException("Unsupported wrapped context version.");
        var context = new WrappedContext(ReadString(reader), ReadString(reader), ReadString(reader), reader.ReadBytes(32));
        if (context.DocumentKey.Length != 32 || stream.Position != stream.Length)
            throw new InvalidDataException("Wrapped context length is invalid.");
        return context;
    }

    private static void WriteString(BinaryWriter writer, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        if (bytes.Length > byte.MaxValue) throw new CryptographicException("Wrapped context identifier is too long.");
        writer.Write((byte)bytes.Length);
        writer.Write(bytes);
    }

    private static string ReadString(BinaryReader reader)
    {
        var length = reader.ReadByte();
        var bytes = reader.ReadBytes(length);
        if (bytes.Length != length) throw new EndOfStreamException();
        return new UTF8Encoding(false, true).GetString(bytes);
    }

    private sealed record WrappedContext(
        string RecipientId, string RecipientKeyId, string DocumentKeyId, byte[] DocumentKey);
}
