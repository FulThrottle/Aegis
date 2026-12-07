using Aegis.Application.Abstractions.Authentication;
using CryptorWinUIDLL;

namespace Aegis.Infrastructure.Authentication.WindowsHello;

public sealed class WindowsHelloAuthenticationService : IAuthenticationService
{
    private readonly WindowsHelloAuth _windowsHelloAuth;

    public WindowsHelloAuthenticationService()
        : this(new WindowsHelloAuth())
    {
    }

    internal WindowsHelloAuthenticationService(WindowsHelloAuth windowsHelloAuth)
    {
        _windowsHelloAuth = windowsHelloAuth;
    }

    public async Task<AuthenticationAvailability> GetAvailabilityAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var isAvailable = await _windowsHelloAuth.IsWindowsHelloAvailableAsync();

        return isAvailable
            ? AuthenticationAvailability.Available
            : AuthenticationAvailability.Unavailable;
    }

    public async Task<AuthenticationResult> AuthenticateAsync(
        AuthenticationRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        var availability = await GetAvailabilityAsync(cancellationToken);
        if (availability != AuthenticationAvailability.Available)
        {
            return AuthenticationResult.Unavailable("Windows Hello is not available on this device.");
        }

        var succeeded = await _windowsHelloAuth.AuthenticateAsync();

        return succeeded
            ? AuthenticationResult.Success()
            : AuthenticationResult.Failed("Windows Hello authentication failed.");
    }
}
