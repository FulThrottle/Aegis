namespace Aegis.Application.Abstractions.Authentication;

public sealed record AuthenticationRequest(
    string Reason,
    bool RequireUserVerification = true);
