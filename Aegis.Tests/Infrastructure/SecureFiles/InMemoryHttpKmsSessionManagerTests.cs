using System.Net;
using System.Text;
using Aegis.Application.Abstractions.SecureFiles;
using Aegis.Infrastructure.SecureFiles;

namespace Aegis.Tests.Infrastructure.SecureFiles;

[TestClass]
public sealed class InMemoryHttpKmsSessionManagerTests
{
    [TestMethod]
    public async Task ActivateAndRefresh_KeepOpaqueCredentialsInsideProvider()
    {
        var calls = 0;
        var handler = new StubHandler(request =>
        {
            calls++;
            Assert.AreEqual(request.RequestUri!.AbsolutePath,
                calls == 1 ? "/kms/v1/activation/exchange" : "/kms/v1/sessions/refresh");
            var access = calls == 1 ? "access-1" : "access-2";
            var expiry = calls == 1 ? DateTimeOffset.UtcNow.AddSeconds(5) : DateTimeOffset.UtcNow.AddMinutes(10);
            var json = $$"""
                {"status":"succeeded","data":{"accountId":"account-1","sessionId":"session-1","accessToken":"{{access}}","accessTokenExpiresAt":"{{expiry:O}}","refreshCredential":"refresh-1","refreshCredentialExpiresAt":"{{DateTimeOffset.UtcNow.AddHours(1):O}}"},"error":null}
                """;
            return new HttpResponseMessage(HttpStatusCode.OK)
            { Content = new StringContent(json, Encoding.UTF8, "application/json") };
        });
        using var manager = new InMemoryHttpKmsSessionManager(new HttpClient(handler)
        { BaseAddress = new Uri("https://kms.example") });

        var activated = await manager.ActivateAsync("one-use-code", "device");
        var refreshedToken = await manager.GetAccessTokenAsync();

        Assert.IsTrue(activated.Succeeded);
        Assert.AreEqual("account-1", manager.AccountId);
        Assert.AreEqual("access-2", refreshedToken);
        Assert.AreEqual(2, calls);
        manager.Clear();
        Assert.IsFalse(manager.HasActiveSession);
        Assert.IsNull(manager.AccountId);
    }

    [TestMethod]
    public async Task MissingConfiguration_FailsClosedWithoutRetainingActivationCode()
    {
        using var manager = new InMemoryHttpKmsSessionManager(null);
        var result = await manager.ActivateAsync("one-use-code");
        Assert.AreEqual(KmsSessionStatus.NotConfigured, result.Status);
        Assert.IsNull(await manager.GetAccessTokenAsync());
    }

    [TestMethod]
    public void RuntimeOptions_AllowOnlyHttpsOrExplicitLoopbackHttp()
    {
        Assert.IsTrue(new KmsRuntimeOptions(new Uri("https://kms.example"), false).IsConfigured);
        Assert.IsFalse(new KmsRuntimeOptions(new Uri("http://kms.example"), true).IsConfigured);
        Assert.IsFalse(new KmsRuntimeOptions(new Uri("http://localhost:5000"), false).IsConfigured);
        Assert.IsTrue(new KmsRuntimeOptions(new Uri("http://localhost:5000"), true).IsConfigured);
    }

    [TestMethod]
    public async Task Logout_during_refresh_cannot_restore_previous_account_session()
    {
        InMemoryHttpKmsSessionManager? manager = null;
        var handler = new StubHandler(_ =>
        {
            manager!.Clear();
            var expiry = DateTimeOffset.UtcNow.AddMinutes(10);
            var refresh = DateTimeOffset.UtcNow.AddHours(1);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent($$"""
                {"status":"succeeded","data":{"accountId":"old-account","sessionId":"old-session","accessToken":"old-refreshed","accessTokenExpiresAt":"{{expiry:O}}","refreshCredential":"old-refresh","refreshCredentialExpiresAt":"{{refresh:O}}"},"error":null}
                """, Encoding.UTF8, "application/json") };
        });
        using (manager = new InMemoryHttpKmsSessionManager(new HttpClient(handler) { BaseAddress = new Uri("https://kms.example") }))
        {
            Assert.IsTrue(await manager.AcceptDeviceSessionAsync(new("old-account", "old-session", "old-access",
                DateTimeOffset.UtcNow.AddSeconds(5), "old-refresh", DateTimeOffset.UtcNow.AddHours(1))));
            Assert.IsNull(await manager.GetAccessTokenAsync());
            Assert.IsNull(manager.AccountId); Assert.IsFalse(manager.HasActiveSession);
        }
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }
}
