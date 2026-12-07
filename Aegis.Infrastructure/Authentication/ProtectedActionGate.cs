using Aegis.Application.Abstractions.Authentication;

namespace Aegis.Infrastructure.Authentication;

public sealed class ProtectedActionGate : IProtectedActionGate
{
    private readonly IAuthenticationService _authenticationService;
    private readonly IApplicationTerminationService _terminationService;

    public ProtectedActionGate(
        IAuthenticationService authenticationService,
        IApplicationTerminationService terminationService)
    {
        _authenticationService = authenticationService;
        _terminationService = terminationService;
    }

    public async Task<ProtectedActionResult> AuthenticateForProtectedActionAsync(
        ProtectedActionRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        try
        {
            var authenticationResult = await _authenticationService.AuthenticateAsync(
                new AuthenticationRequest(request.Reason, request.RequireUserVerification),
                cancellationToken);

            if (authenticationResult.Succeeded)
            {
                return ProtectedActionResult.Allowed();
            }

            _terminationService.Terminate(1);

            return ProtectedActionResult.DeniedTerminateRequired(
                authenticationResult.Status,
                authenticationResult.FailureReason);
        }
        catch (OperationCanceledException)
        {
            _terminationService.Terminate(1);

            return ProtectedActionResult.DeniedTerminateRequired(
                AuthenticationStatus.Cancelled,
                "Protected action authentication was cancelled.");
        }
        catch (Exception ex)
        {
            _terminationService.Terminate(1);

            return ProtectedActionResult.DeniedTerminateRequired(
                AuthenticationStatus.Failed,
                ex.Message);
        }
    }
}
