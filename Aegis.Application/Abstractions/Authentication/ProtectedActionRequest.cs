namespace Aegis.Application.Abstractions.Authentication;

public sealed record ProtectedActionRequest(
    string Reason,
    bool RequireUserVerification = true);
