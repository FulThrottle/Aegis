using System.Text;
using System.Text.Json.Nodes;
using Aegis.Application.Abstractions.Documents;
using Aegis.Application.Abstractions.Messaging;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Application.Messaging;
using Aegis.Domain.Cryptography;
using Aegis.Domain.Documents;
using Aegis.Domain.Messaging;

namespace Aegis.Tests.Application.Messaging;

[TestClass]
public sealed class JsonAttachmentEnvelopeCodecTests
{
    private readonly JsonAttachmentEnvelopeCodec _codec = new();

    [TestMethod]
    public void EncodeThenDecode_PreservesEncryptedPayloadAndPolicy()
    {
        var (descriptor, payload) = CreateValues();

        var decoded = _codec.Decode(_codec.Encode(descriptor, payload).Content);

        Assert.IsTrue(decoded.Succeeded);
        Assert.IsNotNull(decoded.Descriptor);
        Assert.IsNotNull(decoded.EncryptedPayload);
        Assert.IsTrue(decoded.Descriptor.AccessPolicy.OneOpen);
        Assert.AreEqual(descriptor.AccessPolicy.ExpiresAt, decoded.Descriptor.AccessPolicy.ExpiresAt);
        CollectionAssert.AreEqual(payload.Ciphertext, decoded.EncryptedPayload.Ciphertext);
        CollectionAssert.AreEqual(payload.Nonce, decoded.EncryptedPayload.Nonce);
        CollectionAssert.AreEqual(payload.AuthenticationTag, decoded.EncryptedPayload.AuthenticationTag);
    }

    [TestMethod]
    public void Decode_RejectsUnsupportedEnvelopeVersion()
    {
        var (descriptor, payload) = CreateValues();
        var node = JsonNode.Parse(_codec.Encode(descriptor, payload).Content)!;
        node["FormatVersion"] = 99;

        var result = _codec.Decode(Encoding.UTF8.GetBytes(node.ToJsonString()));

        Assert.AreEqual(AttachmentEnvelopeDecodeStatus.UnsupportedVersion, result.Status);
    }

    [TestMethod]
    public void Decode_RejectsInvalidNonceLength()
    {
        var (descriptor, payload) = CreateValues();
        var node = JsonNode.Parse(_codec.Encode(descriptor, payload).Content)!;
        node["Nonce"] = Convert.ToBase64String([1, 2]);

        var result = _codec.Decode(Encoding.UTF8.GetBytes(node.ToJsonString()));

        Assert.AreEqual(AttachmentEnvelopeDecodeStatus.InvalidPayload, result.Status);
        Assert.IsNull(result.EncryptedPayload);
    }

    [TestMethod]
    public void Decode_RejectsOversizedEnvelopeBeforeParsing()
    {
        var result = _codec.Decode(new byte[JsonAttachmentEnvelopeCodec.MaximumEnvelopeSize + 1]);

        Assert.AreEqual(AttachmentEnvelopeDecodeStatus.PayloadTooLarge, result.Status);
    }

    [TestMethod]
    public void Version2_RoundTripsMultipleWrappedRecipientKeysWithoutRawDocumentKey()
    {
        var (descriptor, payload) = CreateValues();
        var recipients = new[]
        {
            new RecipientKeyEnvelope(new RecipientId("@alice:cryptor.zt"), new RecipientKeyId("cert-a"),
                payload.KeyId, new AlgorithmName("RSA-OAEP-256"), [10, 11, 12]),
            new RecipientKeyEnvelope(new RecipientId("@bob:cryptor.zt"), new RecipientKeyId("cert-b"),
                payload.KeyId, new AlgorithmName("RSA-OAEP-256"), [20, 21, 22])
        };

        var encoded = _codec.EncodeForRecipients(descriptor, payload, recipients);
        var decoded = _codec.Decode(encoded.Content);

        Assert.IsTrue(decoded.Succeeded);
        Assert.HasCount(2, decoded.RecipientKeyEnvelopes!);
        CollectionAssert.AreEqual(recipients[1].WrappedKeyMaterial,
            decoded.RecipientKeyEnvelopes![1].WrappedKeyMaterial);
        Assert.IsFalse(Encoding.UTF8.GetString(encoded.Content).Contains(Convert.ToBase64String(new byte[32]), StringComparison.Ordinal));
    }

    [TestMethod]
    public void Version2_RejectsMissingRecipientEnvelopes()
    {
        var (descriptor, payload) = CreateValues();
        var node = JsonNode.Parse(_codec.Encode(descriptor, payload).Content)!;
        node["FormatVersion"] = 2;

        var result = _codec.Decode(Encoding.UTF8.GetBytes(node.ToJsonString()));

        Assert.AreEqual(AttachmentEnvelopeDecodeStatus.InvalidPayload, result.Status);
    }

    private static (SecureDocumentDescriptor Descriptor, EncryptedDocumentPayload Payload) CreateValues()
    {
        var expiresAt = DateTimeOffset.UtcNow.AddHours(1);
        var accessPolicy = new DocumentAccessPolicy(true, TimeSpan.FromMinutes(30), expiresAt);
        var encryptionPolicy = new EncryptionPolicy(
            EncryptedPayloadVersion.Current, AlgorithmName.Aes256Gcm, KeyScope.LocalUser,
            accessPolicy.TimeToLive, accessPolicy.OneOpen);
        var descriptor = new SecureDocumentDescriptor(
            new SecureDocumentMetadata(new DocumentId("doc-1"), new DocumentName("notes.txt"),
                DocumentContentType.PlainText, 4, DateTimeOffset.UnixEpoch),
            DocumentLifecycleState.Encrypted, accessPolicy, encryptionPolicy);
        var payload = new EncryptedDocumentPayload(
            [1, 2, 3, 4], new byte[12], new byte[16], new KeyId("key-1"),
            EncryptedPayloadVersion.Current, AlgorithmName.Aes256Gcm);
        return (descriptor, payload);
    }
}
