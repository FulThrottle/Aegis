using System.Net.Http.Headers;
using System.Net.Http.Json;
using Aegis.Application.Abstractions.Authentication;
using Aegis.Application.Abstractions.SecureFiles;

namespace Aegis.Infrastructure.SecureFiles;

public sealed class HttpRecipientIdentityEnrollment(HttpClient http, IKmsSessionManager sessions,
    IRecipientPrivateKeyProvider keys, IProtectedActionGate gate) : IRecipientIdentityEnrollment
{
    public async Task<bool> EnrollAsync(CancellationToken cancellationToken = default)
    {
        if (sessions.AccountId is not { } account) return false;
        var verified = await gate.AuthenticateForProtectedActionAsync(new("Confirm recipient key enrollment."), cancellationToken);
        if (!verified.Succeeded) return false;
        var key = await keys.GetOrCreatePublicKeyAsync(account, cancellationToken);
        var token = await sessions.GetAccessTokenAsync(cancellationToken);
        if (token is null) return false;
        var operation = Guid.NewGuid();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/kms/v1/recipients/enroll");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.TryAddWithoutValidation("Idempotency-Key", operation.ToString("D"));
        request.Content = JsonContent.Create(new { key.KeyId, key.Algorithm, key.PublicKey, OperationId = operation });
        using var response = await http.SendAsync(request, cancellationToken);
        return response.IsSuccessStatusCode;
    }
}
