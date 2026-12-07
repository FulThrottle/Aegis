using Aegis.Kms.Application.Keys;
using Aegis.Kms.Application.Policies;

namespace Aegis.Kms.Tests;

[TestClass]
public sealed class DocumentReleaseServiceTests
{
    [TestMethod]
    public async Task Provider_is_called_only_after_policy_authorization()
    {
        var policy = new StubPolicyStore(new PolicyAuthorizationResult(PolicyAuthorizationStatus.Revoked));
        var keyStore = new StubWrappedKeyStore();
        var provider = new StubKeyProvider();
        var service = new DocumentReleaseService(policy, keyStore, provider);

        using var result = await service.AuthorizeAndPrepareAsync(Request());

        Assert.AreEqual(DocumentReleaseStatus.Revoked, result.Status);
        Assert.AreEqual(0, keyStore.Calls);
        Assert.AreEqual(0, provider.Calls);
    }

    [TestMethod]
    public async Task Provider_failure_can_retry_same_release_session_without_second_redemption()
    {
        var expires = DateTimeOffset.UtcNow.AddMinutes(1);
        var policy = new StubPolicyStore(
            new PolicyAuthorizationResult(PolicyAuthorizationStatus.Authorized, "release", expires),
            new PolicyAuthorizationResult(PolicyAuthorizationStatus.RetrySameOperation, "release", expires));
        var keyStore = new StubWrappedKeyStore();
        var provider = new StubKeyProvider(failFirst: true);
        var service = new DocumentReleaseService(policy, keyStore, provider);

        using var first = await service.AuthorizeAndPrepareAsync(Request());
        using var retry = await service.AuthorizeAndPrepareAsync(Request());

        Assert.AreEqual(DocumentReleaseStatus.ProviderUnavailable, first.Status);
        Assert.AreEqual(DocumentReleaseStatus.RetryMaterialReady, retry.Status);
        Assert.AreEqual("release", retry.ReleaseSessionId);
        CollectionAssert.AreEqual(Enumerable.Repeat((byte)0x5A, 32).ToArray(), retry.Material!.Material.ToArray());
        Assert.AreEqual(2, policy.Calls);
        Assert.AreEqual(2, provider.Calls);
    }

    private static AuthorizeDocumentRequest Request() =>
        new("account", "session", "document", "grant", Guid.Parse("c954e123-1630-4e97-a61e-cb90ea7864dc"),
            new string('A', 64), "package", "policy", "registration");

    private sealed class StubPolicyStore(params PolicyAuthorizationResult[] results) : IDocumentPolicyStore
    {
        private readonly Queue<PolicyAuthorizationResult> _results = new(results);
        public int Calls { get; private set; }

        public Task<PolicyAuthorizationResult> AuthorizeAsync(AuthorizeDocumentRequest request, CancellationToken cancellationToken = default)
        {
            Calls++;
            return Task.FromResult(_results.Dequeue());
        }

        public Task<PolicyMutationResult> RevokeAsync(RevokeDocumentCommand command, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task<PolicyMutationResult> UpdateDeliveryAsync(UpdateDeliveryCommand command, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }

    private sealed class StubWrappedKeyStore : IWrappedDocumentKeyStore
    {
        public int Calls { get; private set; }

        public Task<WrappedDocumentKey?> ReadWrappedKeyAsync(string documentId, CancellationToken cancellationToken = default)
        {
            Calls++;
            return Task.FromResult<WrappedDocumentKey?>(new("development-v1", "RSA-OAEP-256", new byte[] { 1 }));
        }
    }

    private sealed class StubKeyProvider(bool failFirst = false) : IKmsKeyProvider
    {
        public int Calls { get; private set; }

        public ValueTask<bool> IsReadyAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult(true);
        public ValueTask<KeyProviderDescriptor?> GetDescriptorAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<KeyProviderDescriptor?>(null);

        public ValueTask<KeyUnwrapResult> UnwrapAsync(WrappedDocumentKey wrappedKey, CancellationToken cancellationToken = default)
        {
            Calls++;
            if (failFirst && Calls == 1)
            {
                return ValueTask.FromResult(new KeyUnwrapResult(KeyUnwrapStatus.ProviderUnavailable));
            }

            return ValueTask.FromResult(new KeyUnwrapResult(
                KeyUnwrapStatus.Succeeded,
                new StubLease(Enumerable.Repeat((byte)0x5A, 32).ToArray())));
        }
    }

    private sealed class StubLease(byte[] material) : IKeyMaterialLease
    {
        private readonly byte[] _material = material;
        public ReadOnlyMemory<byte> Material => _material;
        public bool IsDisposed { get; private set; }
        public void Dispose()
        {
            Array.Clear(_material);
            IsDisposed = true;
        }
    }
}
