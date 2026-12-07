using System.Data.Common;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Aegis.Kms.Application.Sessions;
using Aegis.Kms.Application.Policies;
using Aegis.Kms.Infrastructure.Persistence;
using Fido2NetLib;
using Fido2NetLib.Objects;

namespace Aegis.Kms.Infrastructure.Sessions;
public sealed record WebAccessOptions(DeviceAccessChallenge Challenge,string Mode,JsonElement PublicKey);
public sealed class WebDeviceAccessService(SqliteKmsOptions options,IServerClock clock,SqliteDeviceAccessStore devices)
{
    private readonly Fido2 _fido=new(new Fido2Configuration {ServerDomain="localhost",ServerName="Aegis Web",Origins=new HashSet<string>{"http://localhost:18084"}});
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web);
    private sealed record Credential(string Account,string Id,byte[] Key,uint Counter);
    private async Task<Credential?> ReadCredential(string key,CancellationToken ct)
    {
        await using var c=options.CreateConnection();await c.OpenAsync(ct);
        using var q=c.CreateCommand();q.CommandText="SELECT account_id,credential_id,public_key,sign_count FROM web_auth_credentials WHERE key_id=@k;";q.Parameters.AddWithValue("@k",key);
        using var r=await q.ExecuteReaderAsync(ct);return await r.ReadAsync(ct)?new(r.GetString(0),r.GetString(1),Convert.FromBase64String(r.GetString(2)),Convert.ToUInt32(r.GetValue(3))):null;
    }
    public async Task<WebAccessOptions?> BeginAsync(string account,string publicKey,string hostname,string purpose,CancellationToken ct=default)
    {
        var challenge=await devices.BeginAsync(account,publicKey,hostname,purpose,ct);if(challenge is null)return null;
        var known=await ReadCredential(challenge.KeyId,ct);if(known is not null && known.Account!=account)return null;
        var hash=SHA256.HashData(Convert.FromBase64String(challenge.Payload));
        string mode,json;
        if(known is null)
        {
            if(purpose!="register")return null;
            var create=_fido.RequestNewCredential(new RequestNewCredentialParams {
                User=new Fido2User {Id=SHA256.HashData(Encoding.UTF8.GetBytes(account+"\n"+challenge.KeyId)),Name=account,DisplayName=account},
                AuthenticatorSelection=new AuthenticatorSelection {UserVerification=UserVerificationRequirement.Required,ResidentKey=ResidentKeyRequirement.Discouraged},
                AttestationPreference=AttestationConveyancePreference.None});
            create.Challenge=hash;mode="create";json=create.ToJson();
        }
        else
        {
            var assertion=_fido.GetAssertionOptions(new GetAssertionOptionsParams {AllowedCredentials=[new PublicKeyCredentialDescriptor(Convert.FromBase64String(known.Id))],UserVerification=UserVerificationRequirement.Required});
            assertion.Challenge=hash;mode="get";json=assertion.ToJson();
        }
        await using var c=options.CreateConnection();await c.OpenAsync(ct);using var t=await c.BeginSecurityTransactionAsync(ct);
        using var q=c.CreateCommand();q.Transaction=t;q.CommandText="DELETE FROM web_auth_challenges WHERE expires_at<@old; INSERT INTO web_auth_challenges(challenge_id,account_id,key_id,mode,options_json,expires_at,state) VALUES(@id,@a,@k,@m,@j,@e,'Issued');";
        q.Parameters.AddWithValue("@old",clock.UtcNow.AddDays(-1).ToString("O"));q.Parameters.AddWithValue("@id",challenge.ChallengeId);q.Parameters.AddWithValue("@a",account);q.Parameters.AddWithValue("@k",challenge.KeyId);q.Parameters.AddWithValue("@m",mode);q.Parameters.AddWithValue("@j",json);q.Parameters.AddWithValue("@e",challenge.ExpiresAt.ToString("O"));await q.ExecuteNonQueryAsync(ct);await t.CommitAsync(ct);
        return new(challenge,mode,JsonDocument.Parse(json).RootElement.Clone());
    }
    public async Task<DeviceAccessCompletion> CompleteAsync(string account,string challengeId,string rsaSignature,JsonElement response,CancellationToken ct=default)
    {
        string key,mode,json;
        await using(var c=options.CreateConnection())
        {
            await c.OpenAsync(ct);using var t=await c.BeginSecurityTransactionAsync(ct);using var q=c.CreateCommand();q.Transaction=t;
            q.CommandText="SELECT key_id,mode,options_json FROM web_auth_challenges WHERE challenge_id=@id AND account_id=@a AND state='Issued' AND expires_at>@now;";
            q.Parameters.AddWithValue("@id",challengeId);q.Parameters.AddWithValue("@a",account);q.Parameters.AddWithValue("@now",clock.UtcNow.ToString("O"));
            using var rd=await q.ExecuteReaderAsync(ct);if(!await rd.ReadAsync(ct))return new("InvalidChallenge");key=rd.GetString(0);mode=rd.GetString(1);json=rd.GetString(2);await rd.DisposeAsync();
            q.CommandText="UPDATE web_auth_challenges SET state='Used' WHERE challenge_id=@id;";await q.ExecuteNonQueryAsync(ct);await t.CommitAsync(ct);
        }
        Credential verified;
        try
        {
            if(mode=="create")
            {
                var result=await _fido.MakeNewCredentialAsync(new MakeNewCredentialParams {
                    AttestationResponse=response.Deserialize<AuthenticatorAttestationRawResponse>(Json)!,OriginalOptions=CredentialCreateOptions.FromJson(json),
                    IsCredentialIdUniqueToUserCallback=async(args,token)=>{
                        await using var c=options.CreateConnection();await c.OpenAsync(token);using var q=c.CreateCommand();q.CommandText="SELECT COUNT(*) FROM web_auth_credentials WHERE credential_id=@id;";q.Parameters.AddWithValue("@id",Convert.ToBase64String(args.CredentialId));return Convert.ToInt64(await q.ExecuteScalarAsync(token))==0;
                    }},ct);
                verified=new(account,Convert.ToBase64String(result.Id),result.PublicKey,result.SignCount);
            }
            else
            {
                var stored=await ReadCredential(key,ct);if(stored is null || stored.Account!=account)return new("InvalidSignature");
                var assertion=response.Deserialize<AuthenticatorAssertionRawResponse>(Json)!;
                if(!CryptographicOperations.FixedTimeEquals(assertion.RawId,Convert.FromBase64String(stored.Id)))return new("InvalidSignature");
                var result=await _fido.MakeAssertionAsync(new MakeAssertionParams {AssertionResponse=assertion,OriginalOptions=AssertionOptions.FromJson(json),StoredPublicKey=stored.Key,StoredSignatureCounter=stored.Counter,
                    IsUserHandleOwnerOfCredentialIdCallback=(args,_)=>Task.FromResult(args.UserHandle is null || CryptographicOperations.FixedTimeEquals(args.UserHandle,SHA256.HashData(Encoding.UTF8.GetBytes(account+"\n"+key))))},ct);
                verified=stored with {Counter=result.SignCount};
            }
        }
        catch(Exception e) when(e is not OperationCanceledException) {return new("InvalidSignature");}
        await using(var c=options.CreateConnection())
        {
            await c.OpenAsync(ct);using var t=await c.BeginSecurityTransactionAsync(ct);using var q=c.CreateCommand();q.Transaction=t;
            q.CommandText=mode=="create"?"INSERT INTO web_auth_credentials(key_id,account_id,credential_id,public_key,sign_count) VALUES(@k,@a,@id,@pub,@count) ON CONFLICT DO NOTHING;":"UPDATE web_auth_credentials SET sign_count=@count WHERE key_id=@k AND account_id=@a AND (sign_count=0 OR @count>sign_count);";
            q.Parameters.AddWithValue("@k",key);q.Parameters.AddWithValue("@a",account);q.Parameters.AddWithValue("@id",verified.Id);q.Parameters.AddWithValue("@pub",Convert.ToBase64String(verified.Key));q.Parameters.AddWithValue("@count",(long)verified.Counter);
            if(await q.ExecuteNonQueryAsync(ct)!=1)return new("InvalidSignature");await t.CommitAsync(ct);
        }
        return await devices.CompleteWithWebProofAsync(challengeId,rsaSignature,ct);
    }
}
