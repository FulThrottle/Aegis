namespace Aegis.Application.Abstractions.Authentication;

public interface IAuthenticationService
{
    Task<AuthenticationAvailability> GetAvailabilityAsync(CancellationToken cancellationToken = default);

    Task<AuthenticationResult> AuthenticateAsync(
        AuthenticationRequest request,
        CancellationToken cancellationToken = default);
}
