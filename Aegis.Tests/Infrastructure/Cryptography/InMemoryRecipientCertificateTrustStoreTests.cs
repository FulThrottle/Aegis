using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Messaging;
using Aegis.Infrastructure.Cryptography.Recipients;

namespace Aegis.Tests.Infrastructure.Cryptography;

[TestClass]
public sealed class InMemoryRecipientCertificateTrustStoreTests
{
    [TestMethod]
    public void Evaluate_FailsClosedUntilExplicitEnrollment()
    {
        var store = new InMemoryRecipientCertificateTrustStore();
        var result = store.Evaluate(new RecipientId("@alice:cryptor.zt"), new RecipientKeyId("thumbprint-1"));
        Assert.AreEqual(RecipientCertificateTrustStatus.NotEnrolled, result.Status);
    }

    [TestMethod]
    public void Enroll_PinsKeyAndRejectsSilentReplacement()
    {
        var store = new InMemoryRecipientCertificateTrustStore();
        var recipient = new RecipientId("@alice:cryptor.zt");
        store.Enroll(recipient, new RecipientKeyId("thumbprint-1"));

        var result = store.Enroll(recipient, new RecipientKeyId("thumbprint-2"));

        Assert.AreEqual(RecipientCertificateTrustStatus.ConflictingEnrollment, result.Status);
        Assert.IsTrue(store.Evaluate(recipient, new RecipientKeyId("thumbprint-1")).IsTrusted);
    }

    [TestMethod]
    public void Revoke_IsStickyAndFailsTrustEvaluation()
    {
        var store = new InMemoryRecipientCertificateTrustStore();
        var recipient = new RecipientId("@alice:cryptor.zt");
        var key = new RecipientKeyId("thumbprint-1");
        store.Enroll(recipient, key);
        store.Revoke(recipient, key);

        Assert.AreEqual(RecipientCertificateTrustStatus.Revoked, store.Evaluate(recipient, key).Status);
        Assert.AreEqual(RecipientCertificateTrustStatus.Revoked, store.Enroll(recipient, key).Status);
    }
}
