using System.Net;
using System.Text;
using Aegis.Kms.Infrastructure.Sessions;
namespace Aegis.Kms.Tests;
[TestClass]
public sealed class MatrixSessionIdentityVerifierTests
{
    [TestMethod]
    public async Task Identity_comes_from_fixed_whoami_response_and_denial_or_malformed_response_fails_closed()
    {
        foreach (var item in new[] {
            (HttpStatusCode.OK, "{\"user_id\":\"@verified:local\"}", "@verified:local"),
            (HttpStatusCode.Unauthorized, "{}", (string?)null),
            (HttpStatusCode.OK, "{\"user_id\":\"wrong\"}", (string?)null),
            (HttpStatusCode.OK, "{\"user_id\":42}", (string?)null),
            (HttpStatusCode.OK, "invalid-json", (string?)null),
            (HttpStatusCode.OK, "{}", (string?)null) })
        {
            var handler = new Handler(request =>
            {
                Assert.AreEqual("http://localhost:18008/_matrix/client/v3/account/whoami", request.RequestUri!.AbsoluteUri);
                Assert.AreEqual("Bearer", request.Headers.Authorization!.Scheme);
                return new(item.Item1) { Content = new StringContent(item.Item2, Encoding.UTF8, "application/json") };
            });
            using var http = new HttpClient(handler) { BaseAddress = new Uri("http://localhost:18008/") };
            Assert.AreEqual(item.Item3, await new MatrixSessionIdentityVerifier(http).VerifyAsync("synthetic-token"));
        }
    }
    [TestMethod]
    public async Task Invalid_tokens_are_rejected_without_any_network_call()
    {
        using var http = new HttpClient(new Handler(_ => throw new AssertFailedException()));
        var verifier = new MatrixSessionIdentityVerifier(http);
        foreach (var token in new[] { "", " ", "bad\ntoken", new string('x', 8193) }) Assert.IsNull(await verifier.VerifyAsync(token));
    }
    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => Task.FromResult(respond(request));
    }
}
