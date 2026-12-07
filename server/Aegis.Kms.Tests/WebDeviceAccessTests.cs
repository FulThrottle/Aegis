using System.Security.Cryptography;
using System.Text.Json;
using Aegis.Kms.Application.Policies;
using Aegis.Kms.Infrastructure.Persistence;
using Aegis.Kms.Infrastructure.Sessions;
using Microsoft.Data.Sqlite;
namespace Aegis.Kms.Tests;
[TestClass] public sealed class WebDeviceAccessTests
{
 [TestMethod] public async Task Options_require_provisioned_account_and_bind_user_verification_to_RSA_challenge()
 {
  await using var f=await Fixture.Create();var o=await f.Web.BeginAsync(Fixture.Account,f.Public,"Browser","register");Assert.IsNotNull(o);Assert.AreEqual("create",o.Mode);
  Assert.AreEqual("required",o.PublicKey.GetProperty("authenticatorSelection").GetProperty("userVerification").GetString());
  var actual=Decode(o.PublicKey.GetProperty("challenge").GetString()!);CollectionAssert.AreEqual(SHA256.HashData(Convert.FromBase64String(o.Challenge.Payload)),actual);
  Assert.IsNull(await f.Web.BeginAsync("@unknown:local",f.Public,"Browser","register"));Assert.IsNull(await f.Web.BeginAsync(Fixture.Account,"invalid-key","Browser","register"));
 }
 [TestMethod] public async Task Wrong_account_expired_and_replayed_WebAuthn_challenges_fail_closed()
 {
  await using var f=await Fixture.Create();var o=(await f.Web.BeginAsync(Fixture.Account,f.Public,"Browser","register"))!;using var bad=JsonDocument.Parse("{}");
  Assert.AreEqual("InvalidChallenge",(await f.Web.CompleteAsync("@other:local",o.Challenge.ChallengeId,"AA==",bad.RootElement)).State);
  Assert.AreEqual("InvalidSignature",(await f.Web.CompleteAsync(Fixture.Account,o.Challenge.ChallengeId,"AA==",bad.RootElement)).State);
  Assert.AreEqual("InvalidChallenge",(await f.Web.CompleteAsync(Fixture.Account,o.Challenge.ChallengeId,"AA==",bad.RootElement)).State);
  var expired=(await f.Web.BeginAsync(Fixture.Account,f.Public,"Browser","register"))!;f.Clock.UtcNow=f.Clock.UtcNow.AddMinutes(3);
  Assert.AreEqual("InvalidChallenge",(await f.Web.CompleteAsync(Fixture.Account,expired.Challenge.ChallengeId,"AA==",bad.RootElement)).State);Assert.IsEmpty(await f.Devices.ListAsync());
 }
 [TestMethod] public async Task Browser_binding_disables_RSA_only_completion_and_reports_actual_protection()
 {
  await using var f=await Fixture.Create();var first=(await f.Devices.BeginAsync(Fixture.Account,f.Public,"Browser","register"))!;
  Assert.AreEqual("Pending",(await f.Devices.CompleteAsync(first.ChallengeId,f.Sign(first.Payload))).State);
  await using(var c=f.Options.CreateConnection()){await c.OpenAsync();using var q=c.CreateCommand();q.CommandText="INSERT INTO web_auth_credentials(key_id,account_id,credential_id,public_key,sign_count) VALUES(@k,@a,'test-only','test-only',0);";var k=q.CreateParameter();k.ParameterName="@k";k.Value=first.KeyId;q.Parameters.Add(k);var a=q.CreateParameter();a.ParameterName="@a";a.Value=Fixture.Account;q.Parameters.Add(a);await q.ExecuteNonQueryAsync();}
  Assert.IsTrue(await f.Devices.DecideAsync(first.KeyId,"approve","test-admin"));var next=(await f.Devices.BeginAsync(Fixture.Account,f.Public,"Browser","signin"))!;
  Assert.AreEqual("WebProofRequired",(await f.Devices.CompleteAsync(next.ChallengeId,f.Sign(next.Payload))).State);
  StringAssert.Contains((await f.Devices.ReadAsync(Fixture.Account,first.KeyId))!.Protection,"WebAuthn");
 }
 private static byte[] Decode(string s)=>Convert.FromBase64String(s.Replace('-','+').Replace('_','/').PadRight((s.Length+3)/4*4,'='));
 private sealed class Clock:IServerClock {public DateTimeOffset UtcNow{get;set;}=DateTimeOffset.UtcNow;}
 private sealed class Fixture:IAsyncDisposable
 {
  public const string Account="@browser:local";private readonly string root=Path.Combine(Path.GetTempPath(),"AegisWebTests",Guid.NewGuid().ToString("N"));private readonly RSA rsa=RSA.Create(2048);
  public Clock Clock{get;}=new();public SqliteKmsOptions Options{get;private set;}=null!;public SqliteDeviceAccessStore Devices{get;private set;}=null!;public WebDeviceAccessService Web{get;private set;}=null!;
  public string Public=>Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());public string Sign(string payload)=>Convert.ToBase64String(rsa.SignData(Convert.FromBase64String(payload),HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1));
  public static async Task<Fixture> Create(){var f=new Fixture();Directory.CreateDirectory(f.root);f.Options=TestDatabase.Create(Path.Combine(f.root,"test.db"));await new SqliteKmsSchema(f.Options).InitializeAsync();var revision=new FileMonotonicSecurityRevisionStore(Path.Combine(f.root,"revision"));var sessions=new SqliteAccountSessionService(f.Options,f.Clock,revision);await sessions.ProvisionAccountAsync(Account);f.Devices=new(f.Options,f.Clock,revision);f.Web=new(f.Options,f.Clock,f.Devices);return f;}
  public ValueTask DisposeAsync(){rsa.Dispose();SqliteConnection.ClearAllPools();Directory.Delete(root,true);return ValueTask.CompletedTask;}
 }
}
