using Aegis.Application.Abstractions.Authentication;
using Aegis.Infrastructure.Authentication;

namespace Aegis.Tests.Infrastructure.Authentication;

[TestClass]
public sealed class ProtectedActionGateTests
{
    [TestMethod]
    public async Task AuthenticateForProtectedActionAsync_WhenAuthenticationSucceeds_AllowsProtectedAction()
    {
        var terminationService = new FakeApplicationTerminationService();
        var gate = new ProtectedActionGate(
            new FakeAuthenticationService(AuthenticationResult.Success()),
            terminationService);

        var result = await gate.AuthenticateForProtectedActionAsync(
            new ProtectedActionRequest("Open encrypted Messenger file"));

        Assert.IsTrue(result.Succeeded);
        Assert.IsFalse(result.RequiresTermination);
        Assert.IsFalse(terminationService.WasTerminated);
    }

    [TestMethod]
    public async Task AuthenticateForProtectedActionAsync_WhenAuthenticationFails_DeniesAndTerminates()
    {
        var terminationService = new FakeApplicationTerminationService();
        var gate = new ProtectedActionGate(
            new FakeAuthenticationService(AuthenticationResult.Failed("Authentication failed.")),
            terminationService);

        var result = await gate.AuthenticateForProtectedActionAsync(
            new ProtectedActionRequest("Open encrypted Messenger file"));

        Assert.IsFalse(result.Succeeded);
        Assert.IsTrue(result.RequiresTermination);
        Assert.AreEqual(AuthenticationStatus.Failed, result.AuthenticationStatus);
        Assert.IsTrue(terminationService.WasTerminated);
    }

    [TestMethod]
    public async Task AuthenticateForProtectedActionAsync_WhenAuthenticationIsCancelled_DeniesAndTerminates()
    {
        var terminationService = new FakeApplicationTerminationService();
        var gate = new ProtectedActionGate(
            new FakeAuthenticationService(AuthenticationResult.Cancelled("Authentication cancelled.")),
            terminationService);

        var result = await gate.AuthenticateForProtectedActionAsync(
            new ProtectedActionRequest("Open encrypted Messenger file"));

        Assert.IsFalse(result.Succeeded);
        Assert.IsTrue(result.RequiresTermination);
        Assert.AreEqual(AuthenticationStatus.Cancelled, result.AuthenticationStatus);
        Assert.IsTrue(terminationService.WasTerminated);
    }

    [TestMethod]
    public async Task AuthenticateForProtectedActionAsync_WhenAuthenticationIsUnavailable_DeniesAndTerminates()
    {
        var terminationService = new FakeApplicationTerminationService();
        var gate = new ProtectedActionGate(
            new FakeAuthenticationService(AuthenticationResult.Unavailable("Windows Hello unavailable.")),
            terminationService);

        var result = await gate.AuthenticateForProtectedActionAsync(
            new ProtectedActionRequest("Open encrypted Messenger file"));

        Assert.IsFalse(result.Succeeded);
        Assert.IsTrue(result.RequiresTermination);
        Assert.AreEqual(AuthenticationStatus.WindowsHelloUnavailable, result.AuthenticationStatus);
        Assert.IsTrue(terminationService.WasTerminated);
    }

    private sealed class FakeAuthenticationService : IAuthenticationService
    {
        private readonly AuthenticationResult _authenticationResult;

        public FakeAuthenticationService(AuthenticationResult authenticationResult)
        {
            _authenticationResult = authenticationResult;
        }

        public Task<AuthenticationAvailability> GetAvailabilityAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(AuthenticationAvailability.Available);

        public Task<AuthenticationResult> AuthenticateAsync(
            AuthenticationRequest request,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(_authenticationResult);
    }

    private sealed class FakeApplicationTerminationService : IApplicationTerminationService
    {
        public bool WasTerminated { get; private set; }

        public int? ExitCode { get; private set; }

        public void Terminate(int exitCode)
        {
            WasTerminated = true;
            ExitCode = exitCode;
        }
    }
}
