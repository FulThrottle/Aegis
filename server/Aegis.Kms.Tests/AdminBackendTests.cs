using System.Net;
using System.Text;
using System.Text.Json;
using Aegis.Kms.Application.Administration;
using Aegis.Kms.Application.Sessions;
using Aegis.Kms.Infrastructure.Administration;
namespace Aegis.Kms.Tests;
[TestClass]
public sealed class AdminBackendTests
{
    [TestMethod]
    public async Task Device_list_uses_only_authenticated_Kms_endpoint_and_preserves_status()
    {
        using var http=new HttpClient(new Handler(request=>
        {
            Assert.AreEqual("http://kms:8080/internal/admin/rpc",request.RequestUri!.AbsoluteUri);
            Assert.AreEqual("Bearer",request.Headers.Authorization!.Scheme);
            using var json=JsonDocument.Parse(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
            Assert.AreEqual("devices",json.RootElement.GetProperty("group").GetString());
            Assert.AreEqual("ListAsync",json.RootElement.GetProperty("method").GetString());
            return new(HttpStatusCode.OK){Content=new StringContent("[{\"accountId\":\"@test:local\",\"keyId\":\"key\",\"hostname\":\"PC\",\"state\":\"Pending\",\"createdAt\":\"2026-10-18T00:00:00Z\"}]",Encoding.UTF8,"application/json")};
        })){BaseAddress=new Uri("http://kms:8080")};
        IDeviceAccessStore backend=new HttpAdminBackend(http,"synthetic-service-token");
        Assert.AreEqual("Pending",(await backend.ListAsync()).Single().State);
    }
    [TestMethod]
    public async Task Unauthorized_backend_cannot_return_admin_data_and_session_auth_is_not_exposed()
    {
        using var http=new HttpClient(new Handler(_=>new(HttpStatusCode.Unauthorized))){BaseAddress=new Uri("http://kms:8080")};
        var backend=new HttpAdminBackend(http,"synthetic-service-token");
        await Assert.ThrowsAsync<HttpRequestException>(async()=>await ((IAdminAccountStore)backend).ReadAccountsAsync());
        await Assert.ThrowsAsync<NotSupportedException>(async()=>await ((IAccountSessionService)backend).AuthenticateAsync("synthetic"));
    }
    [TestMethod]
    public void Internal_synapse_address_requires_explicit_network_flag_and_exact_service_name()
    {
        using var exact=new HttpClient{BaseAddress=new Uri("http://synapse:8008/")};
        Assert.Throws<ArgumentException>(()=>new SynapseAdminGateway(exact,"synthetic"));
        Assert.IsNotNull(new SynapseAdminGateway(exact,"synthetic",true));
        using var other=new HttpClient{BaseAddress=new Uri("http://other-server:8008/")};
        Assert.Throws<ArgumentException>(()=>new SynapseAdminGateway(other,"synthetic",true));
    }
    private sealed class Handler(Func<HttpRequestMessage,HttpResponseMessage> respond):HttpMessageHandler
    {protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)=>Task.FromResult(respond(request));}
}
