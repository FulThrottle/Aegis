using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Cryptography;
using Aegis.Domain.Messaging;

namespace Aegis.Tests.Application.Cryptography;

[TestClass]
public sealed class RecipientKeyEnvelopeTests
{
    [TestMethod]
    public void Envelope_DoesNotExposeMutableWrappedKeyBuffer()
    {
        byte[] wrapped = [1, 2, 3];
        var envelope = new RecipientKeyEnvelope(
            new RecipientId("@alice:cryptor.zt"), new RecipientKeyId("device-1"),
            new KeyId("document-key"), new AlgorithmName("RSA-OAEP-256"), wrapped);

        wrapped[0] = 9;
        var exposed = envelope.WrappedKeyMaterial;
        exposed[1] = 9;

        CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, envelope.WrappedKeyMaterial);
    }

    [TestMethod]
    public void WrapRequest_RequiresAes256KeyAndUsesDefensiveCopies()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new WrapKeyForRecipientRequest(
            new RecipientId("@alice:cryptor.zt"), new RecipientKeyId("device-1"),
            new KeyId("document-key"), new byte[16]));

        var key = new byte[32];
        var request = new WrapKeyForRecipientRequest(
            new RecipientId("@alice:cryptor.zt"), new RecipientKeyId("device-1"),
            new KeyId("document-key"), key);
        key[0] = 1;
        Assert.AreEqual(0, request.DocumentKeyMaterial[0]);
    }

    [TestMethod]
    public void Failure_CannotUseSucceededStatus()
    {
        Assert.ThrowsExactly<ArgumentException>(() =>
            RecipientKeyEnvelopeResult.Failure(RecipientKeyEnvelopeStatus.Succeeded));
    }
}
