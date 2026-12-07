using System.Net;
using System.Text;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Domain.Documents;
using Aegis.Domain.SecureFiles;
using Aegis.Infrastructure.SecureFiles;

namespace Aegis.Tests.Infrastructure.SecureFiles;

[TestClass]
public sealed class HttpKmsPolicyClientTests
{
    private const string Digest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    [TestMethod]
    public async Task AuthorizeOpenAsync_SendsBearerAndIdempotencyKey_AndDecodesMaterial()
    {
        var operation = Guid.NewGuid();
        var handler = new StubHandler(request =>
        {
            Assert.AreEqual("Bearer", request.Headers.Authorization!.Scheme);
            Assert.AreEqual("secret-token", request.Headers.Authorization.Parameter);
            Assert.AreEqual(operation.ToString("D"), request.Headers.GetValues("Idempotency-Key").Single());
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""
                    {"apiVersion":"v1","status":"succeeded","data":{"releaseSessionId":"release-1","releaseMaterial":"WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpa","wrappingKeyId":"recipient-key","wrappingAlgorithm":"RSA-OAEP-256-RECIPIENT","expiresAt":"2099-01-01T00:00:00Z"},"error":null,"serverTime":"2026-07-19T00:00:00Z","correlationId":"test"}
                    """, Encoding.UTF8, "application/json")
            };
        });
        var http = new HttpClient(handler) { BaseAddress = new Uri("https://kms.example") };
        var client = new HttpKmsPolicyClient(http, new StubTokens("secret-token"));

        var result = await client.AuthorizeOpenAsync(new AuthorizeOpenRequest(
            new DocumentId("document-1"), new GrantReference("grant-1"), new PolicyDigest(Digest),
            new RegistrationContextDigest(Digest), new OperationId(operation.ToString("D")), Digest));

        Assert.IsTrue(result.Succeeded);
        CollectionAssert.AreEqual(Enumerable.Repeat((byte)0x5A, 384).ToArray(), result.ReleaseMaterial!.Content);
        result.ReleaseMaterial.Dispose();
    }

    [TestMethod]
    public void Constructor_RejectsUnencryptedNonLoopbackEndpoint()
    {
        var http = new HttpClient(new StubHandler(_ => throw new AssertFailedException()))
        { BaseAddress = new Uri("http://kms.example") };
        Assert.ThrowsExactly<ArgumentException>(() => new HttpKmsPolicyClient(http, new StubTokens("token")));
    }

    [TestMethod]
    public async Task RegistrationMethods_UseAuthenticatedVersionedWireContract()
    {
        var operation = Guid.NewGuid();
        var calls = 0;
        var handler = new StubHandler(request =>
        {
            calls++;
            Assert.AreEqual("secret-token", request.Headers.Authorization!.Parameter);
            var json = calls == 1
                ? """{"apiVersion":"v1","status":"succeeded","data":{"registrationId":"registration-1","documentId":"document-1","grantReference":"grant-1","policyDigest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","registrationContextDigest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","wrappingKeyId":"key-1","wrappingAlgorithm":"RSA-OAEP-256","wrappingPublicKey":"public","createdAt":"2026-07-19T00:00:00Z","expiresAt":"2099-01-01T00:00:00Z"},"error":null,"serverTime":"2026-07-19T00:00:00Z","correlationId":"test"}"""
                : """{"apiVersion":"v1","status":"succeeded","data":{"receiptId":"registration-1","state":"ready_for_delivery"},"error":null,"serverTime":"2026-07-19T00:00:00Z","correlationId":"test"}""";
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
        });
        var client = new HttpKmsPolicyClient(new HttpClient(handler) { BaseAddress = new Uri("https://kms.example") },
            new StubTokens("secret-token"));
        var begin = await client.BeginProtectedDocumentRegistrationAsync(new(
            "recipient-1", new DocumentAccessPolicy(oneOpen: true, expiresAt: DateTimeOffset.UtcNow.AddHours(1)),
            new OperationId(operation.ToString("D")), DocumentContentType.PlainText, 128));
        Assert.IsTrue(begin.Succeeded);
        var registration = begin.Registration!;
        var complete = await client.RegisterProtectedDocumentAsync(new(registration.RegistrationId,
            registration.Descriptor, "recipient-1", new DocumentAccessPolicy(),
            new KmsWrappedDataKey("RSA-OAEP-256", [1, 2, 3], "key-1"), new OperationId(operation.ToString("D")),
            Digest, Digest, 128));
        Assert.IsTrue(complete.Succeeded);
        Assert.AreEqual(2, calls);
    }

    private sealed class StubTokens(string? token) : IKmsAccessTokenProvider
    {
        public ValueTask<string?> GetAccessTokenAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult(token);
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }
}
