using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.Cryptography;
using Aegis.Domain.Cryptography;
using Aegis.Infrastructure.Cryptography;

namespace Aegis.Tests.Infrastructure.Cryptography;

[TestClass]
public sealed class ProtectedKeyMaterialProtectorTests
{
    [TestMethod]
    public async Task ProtectAndUnprotectAsync_WhenAuthenticationSucceeds_RoundtripsKeyMaterial()
    {
        var authenticationService = new FakeAuthenticationService(
            AuthenticationResult.Success(),
            AuthenticationResult.Success());
        var protector = new ProtectedKeyMaterialProtector(authenticationService);
        var keyMaterial = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();
        var keyId = new KeyId("local-user-key");

        var protectResult = await protector.ProtectAsync(keyId, keyMaterial);
        var unprotectResult = await protector.UnprotectAsync(keyId, protectResult.Ciphertext!);

        Assert.AreEqual(EncryptionStatus.Succeeded, protectResult.Status);
        Assert.AreEqual(DecryptionStatus.Succeeded, unprotectResult.Status);
        Assert.AreEqual(2, authenticationService.AuthenticateCallCount);
        CollectionAssert.AreNotEqual(keyMaterial, protectResult.Ciphertext);
        CollectionAssert.AreEqual(keyMaterial, unprotectResult.Plaintext);
    }

    [TestMethod]
    public async Task ProtectAsync_WhenAuthenticationFails_DoesNotReturnProtectedPayload()
    {
        var authenticationService = new FakeAuthenticationService(
            AuthenticationResult.Failed("Authentication failed."));
        var protector = new ProtectedKeyMaterialProtector(authenticationService);

        var result = await protector.ProtectAsync(new KeyId("local-user-key"), [1, 2, 3]);

        Assert.AreEqual(EncryptionStatus.AuthenticationFailed, result.Status);
        Assert.IsNull(result.Ciphertext);
        Assert.AreEqual(1, authenticationService.AuthenticateCallCount);
    }

    [TestMethod]
    public async Task UnprotectAsync_WhenAuthenticationIsCancelled_DoesNotReturnKeyMaterial()
    {
        var authenticationService = new FakeAuthenticationService(
            AuthenticationResult.Success(),
            AuthenticationResult.Cancelled("Authentication cancelled."));
        var protector = new ProtectedKeyMaterialProtector(authenticationService);
        var protectResult = await protector.ProtectAsync(new KeyId("local-user-key"), [1, 2, 3, 4]);

        var result = await protector.UnprotectAsync(new KeyId("local-user-key"), protectResult.Ciphertext!);

        Assert.AreEqual(DecryptionStatus.Cancelled, result.Status);
        Assert.IsNull(result.Plaintext);
        Assert.AreEqual(2, authenticationService.AuthenticateCallCount);
    }

    [TestMethod]
    public async Task UnprotectAsync_WithDifferentKeyId_ReturnsAuthenticationFailed()
    {
        var authenticationService = new FakeAuthenticationService(
            AuthenticationResult.Success(),
            AuthenticationResult.Success());
        var protector = new ProtectedKeyMaterialProtector(authenticationService);
        var protectResult = await protector.ProtectAsync(new KeyId("key-one"), [1, 2, 3, 4]);

        var result = await protector.UnprotectAsync(new KeyId("key-two"), protectResult.Ciphertext!);

        Assert.AreEqual(DecryptionStatus.AuthenticationFailed, result.Status);
        Assert.IsNull(result.Plaintext);
    }

    [TestMethod]
    public async Task ProtectAsync_UsesWindowsHelloReason()
    {
        var authenticationService = new FakeAuthenticationService(AuthenticationResult.Success());
        var protector = new ProtectedKeyMaterialProtector(authenticationService);

        await protector.ProtectAsync(new KeyId("local-user-key"), [1, 2, 3, 4]);

        StringAssert.Contains(authenticationService.LastRequest?.Reason, "protecting local key material");
        Assert.IsTrue(authenticationService.LastRequest?.RequireUserVerification);
    }

    private sealed class FakeAuthenticationService : IAuthenticationService
    {
        private readonly Queue<AuthenticationResult> _results;

        public FakeAuthenticationService(params AuthenticationResult[] results)
        {
            _results = new Queue<AuthenticationResult>(results);
        }

        public int AuthenticateCallCount { get; private set; }

        public AuthenticationRequest? LastRequest { get; private set; }

        public Task<AuthenticationAvailability> GetAvailabilityAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(AuthenticationAvailability.Available);

        public Task<AuthenticationResult> AuthenticateAsync(
            AuthenticationRequest request,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            AuthenticateCallCount++;
            LastRequest = request;

            return Task.FromResult(_results.Dequeue());
        }
    }
}
