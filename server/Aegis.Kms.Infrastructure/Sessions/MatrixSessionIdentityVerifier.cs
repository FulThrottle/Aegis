using System.Net.Http.Headers;
using System.Text.Json;
namespace Aegis.Kms.Infrastructure.Sessions;
public sealed class MatrixSessionIdentityVerifier(HttpClient http)
{
    public async Task<string?> VerifyAsync(string token,CancellationToken ct=default)
    {
        if(string.IsNullOrWhiteSpace(token) || token.Length>8192 || token.Any(char.IsControl)) return null;
        try
        {
            using var request=new HttpRequestMessage(HttpMethod.Get,"_matrix/client/v3/account/whoami");
            request.Headers.Authorization=new AuthenticationHeaderValue("Bearer",token);
            using var response=await http.SendAsync(request,ct);
            if(!response.IsSuccessStatusCode) return null;
            using var json=JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
            var id=json.RootElement.GetProperty("user_id").GetString();
            return id is {Length:>0 and <=128} && id.StartsWith('@') && id.Contains(':') ? id:null;
        }
        catch(Exception e) when(e is HttpRequestException or JsonException or InvalidOperationException or KeyNotFoundException or TaskCanceledException) {return null;}
    }
}
