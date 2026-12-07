using System.Text.Json;
using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Application.Abstractions.Messaging;
using Aegis.Domain.Cryptography;
using Aegis.Domain.Documents;
using Aegis.Domain.Messaging;

namespace Aegis.Application.Messaging;

public sealed class JsonAttachmentEnvelopeCodec : IAttachmentEnvelopeCodec
{
    public const string SecureAttachmentContentType = "application/vnd.aegis.secure-document+json";
    public const int MaximumEnvelopeSize = 32 * 1024 * 1024;
    private const int FormatVersion = 1;
    private static readonly JsonSerializerOptions Options = new() { MaxDepth = 8 };

    public PreparedAttachment Encode(SecureDocumentDescriptor descriptor, EncryptedDocumentPayload payload)
        => EncodeCore(descriptor, payload, 1, null);

    public PreparedAttachment EncodeForRecipients(
        SecureDocumentDescriptor descriptor,
        EncryptedDocumentPayload payload,
        IReadOnlyCollection<RecipientKeyEnvelope> recipientKeyEnvelopes)
    {
        ArgumentNullException.ThrowIfNull(recipientKeyEnvelopes);
        if (recipientKeyEnvelopes.Count == 0) throw new ArgumentException("At least one recipient key envelope is required.", nameof(recipientKeyEnvelopes));
        return EncodeCore(descriptor, payload, 2, recipientKeyEnvelopes);
    }

    private static PreparedAttachment EncodeCore(
        SecureDocumentDescriptor descriptor,
        EncryptedDocumentPayload payload,
        int formatVersion,
        IReadOnlyCollection<RecipientKeyEnvelope>? recipientKeyEnvelopes)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        ArgumentNullException.ThrowIfNull(payload);
        var metadata = descriptor.Metadata;
        var envelope = new Envelope(
            formatVersion, metadata.Id.Value, metadata.Name.Value, metadata.ContentType.Value,
            metadata.SizeInBytes, metadata.CreatedAt, descriptor.AccessPolicy.OneOpen,
            descriptor.AccessPolicy.TimeToLive?.Ticks, descriptor.AccessPolicy.ExpiresAt,
            payload.KeyId.Value, payload.PayloadVersion.Value, payload.AlgorithmName.Value,
            Convert.ToBase64String(payload.Nonce), Convert.ToBase64String(payload.AuthenticationTag),
            Convert.ToBase64String(payload.Ciphertext),
            recipientKeyEnvelopes?.Select(x => new RecipientEnvelope(
                x.RecipientId.Value, x.RecipientKeyId.Value, x.DocumentKeyId.Value,
                x.WrappingAlgorithm.Value, Convert.ToBase64String(x.WrappedKeyMaterial))).ToArray());
        var bytes = JsonSerializer.SerializeToUtf8Bytes(envelope, Options);
        if (bytes.Length > MaximumEnvelopeSize)
        {
            throw new InvalidOperationException("Encrypted attachment envelope exceeds the supported size limit.");
        }

        return new PreparedAttachment(metadata.Name.Value + ".aegis", SecureAttachmentContentType, bytes);
    }

    public AttachmentEnvelopeDecodeResult Decode(ReadOnlyMemory<byte> content)
    {
        if (content.IsEmpty)
            return Invalid("Attachment envelope is empty.");
        if (content.Length > MaximumEnvelopeSize)
            return AttachmentEnvelopeDecodeResult.Failure(AttachmentEnvelopeDecodeStatus.PayloadTooLarge, "Attachment envelope exceeds the supported size limit.");

        try
        {
            var envelope = JsonSerializer.Deserialize<Envelope>(content.Span, Options);
            if (envelope is null) return Invalid("Attachment envelope is missing.");
            if (envelope.FormatVersion is not (1 or 2))
                return AttachmentEnvelopeDecodeResult.Failure(AttachmentEnvelopeDecodeStatus.UnsupportedVersion, "Attachment envelope version is unsupported.");
            if (envelope.PayloadVersion != EncryptedPayloadVersion.Current.Value || envelope.Algorithm != AlgorithmName.Aes256Gcm.Value)
                return Invalid("Attachment cryptographic metadata is unsupported.");
            if (envelope.ContentType != DocumentContentType.PlainText.Value || envelope.PlaintextSize < 0)
                return Invalid("Attachment document metadata is invalid.");

            var nonce = Convert.FromBase64String(envelope.Nonce);
            var tag = Convert.FromBase64String(envelope.AuthenticationTag);
            var ciphertext = Convert.FromBase64String(envelope.Ciphertext);
            if (nonce.Length != 12 || tag.Length != 16 || ciphertext.LongLength != envelope.PlaintextSize)
                return Invalid("Attachment encrypted payload lengths are invalid.");

            TimeSpan? ttl = envelope.TimeToLiveTicks is { } ticks ? TimeSpan.FromTicks(ticks) : null;
            var policy = new DocumentAccessPolicy(envelope.OneOpen, ttl, envelope.ExpiresAt);
            var encryptionPolicy = new EncryptionPolicy(
                EncryptedPayloadVersion.Current, AlgorithmName.Aes256Gcm, KeyScope.LocalUser, ttl, envelope.OneOpen);
            var descriptor = new SecureDocumentDescriptor(
                new SecureDocumentMetadata(new DocumentId(envelope.DocumentId), new DocumentName(envelope.FileName),
                    DocumentContentType.PlainText, envelope.PlaintextSize, envelope.CreatedAt),
                DocumentLifecycleState.Encrypted, policy, encryptionPolicy);
            var payload = new EncryptedDocumentPayload(ciphertext, nonce, tag, new KeyId(envelope.KeyId),
                EncryptedPayloadVersion.Current, AlgorithmName.Aes256Gcm);
            var recipientEnvelopes = DecodeRecipientEnvelopes(envelope, payload.KeyId);
            if (recipientEnvelopes is null) return Invalid("Attachment recipient key envelopes are invalid.");
            return AttachmentEnvelopeDecodeResult.Success(descriptor, payload, recipientEnvelopes);
        }
        catch (Exception exception) when (exception is JsonException or FormatException or ArgumentException or OverflowException)
        {
            return Invalid("Attachment envelope is malformed.");
        }
    }

    private static AttachmentEnvelopeDecodeResult Invalid(string reason) =>
        AttachmentEnvelopeDecodeResult.Failure(AttachmentEnvelopeDecodeStatus.InvalidPayload, reason);

    private static IReadOnlyList<RecipientKeyEnvelope>? DecodeRecipientEnvelopes(Envelope envelope, KeyId documentKeyId)
    {
        if (envelope.FormatVersion == 1) return envelope.Recipients is null or { Length: 0 } ? [] : null;
        if (envelope.Recipients is not { Length: > 0 }) return null;
        var results = new List<RecipientKeyEnvelope>(envelope.Recipients.Length);
        var targets = new HashSet<string>(StringComparer.Ordinal);
        foreach (var recipient in envelope.Recipients)
        {
            var wrapped = Convert.FromBase64String(recipient.WrappedKey);
            if (wrapped.Length is 0 or > 1024 || recipient.DocumentKeyId != documentKeyId.Value ||
                !targets.Add(recipient.RecipientId + "\0" + recipient.RecipientKeyId)) return null;
            results.Add(new RecipientKeyEnvelope(new RecipientId(recipient.RecipientId),
                new RecipientKeyId(recipient.RecipientKeyId), documentKeyId,
                new AlgorithmName(recipient.WrappingAlgorithm), wrapped));
        }
        return results;
    }

    private sealed record Envelope(int FormatVersion, string DocumentId, string FileName, string ContentType,
        long PlaintextSize, DateTimeOffset CreatedAt, bool OneOpen, long? TimeToLiveTicks, DateTimeOffset? ExpiresAt,
        string KeyId, int PayloadVersion, string Algorithm, string Nonce, string AuthenticationTag, string Ciphertext,
        RecipientEnvelope[]? Recipients);

    private sealed record RecipientEnvelope(
        string RecipientId, string RecipientKeyId, string DocumentKeyId, string WrappingAlgorithm, string WrappedKey);
}
