namespace Aegis.Application.Abstractions.Authentication;

public interface IProtectedActionGate
{
    Task<ProtectedActionResult> AuthenticateForProtectedActionAsync(
        ProtectedActionRequest request,
        CancellationToken cancellationToken = default);
}
