using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class ProviderRecoveryDispatcherTests
{
    private const string Issuer = "http://127.0.0.1:5081/realms/business";
    private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => send(request, ct);
    }
    private static HttpResponseMessage Reply(HttpStatusCode code, object? body = null) => new(code)
    { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };

    [Fact]
    public async Task LegacyMutableAddressDispatchIsNeverUsed()
    {
        using var provider=new ProviderRecoveryDispatcher(Issuer,new string('a',64),
            new Handler((_,_)=>throw new InvalidOperationException("Legacy dispatch must not issue HTTP.")));
        var target=new RecoveryDispatchTarget(Issuer,Guid.NewGuid().ToString("D"),"recipient@example.invalid",Guid.NewGuid());
        Assert.Equal(RecoveryDispatchOutcome.Denied,await provider.DispatchAsync(target,default));
    }

    [Theory]
    [InlineData("matching","Accepted",1)]
    [InlineData("wrong-realm","Denied",0)]
    [InlineData("wrong-case","Denied",0)]
    [InlineData("wrong-permit","Denied",0)]
    [InlineData("wrong-subject","Denied",0)]
    [InlineData("wrong-credential","Denied",0)]
    [InlineData("extension-denied","Unavailable",1)]
    [InlineData("extension-conflict","Unavailable",1)]
    [InlineData("extension-missing","Unavailable",1)]
    [InlineData("uncertain","Unavailable",1)]
    public async Task OnlyCommittedPermitEndpointIsCalledWithoutAnyMutableTargetFields(string variation,string expected,int calls)
    {
        var subject=Guid.NewGuid().ToString("D");var credential=Guid.NewGuid();var recovery=Guid.NewGuid();
        var permit=RandomNumberGenerator.GetBytes(variation=="wrong-permit"?31:32);
        var count=0;
        using var provider=new ProviderRecoveryDispatcher(Issuer,new string('a',64),new Handler((request,_)=>
        {
            count++;
            Assert.Equal(HttpMethod.Post,request.Method);
            Assert.Equal(Issuer+"/shift-recovery/dispatch",request.RequestUri!.AbsoluteUri);
            Assert.Equal("ShiftRecovery",request.Headers.Authorization!.Scheme);
            Assert.Equal(Convert.ToHexString(permit),request.Headers.Authorization.Parameter);
            Assert.Equal(recovery.ToString("D"),Assert.Single(request.Headers.GetValues("X-Shift-Recovery-Case")));
            Assert.Null(request.Content);
            Assert.DoesNotContain(subject,request.RequestUri.AbsoluteUri,StringComparison.Ordinal);
            Assert.DoesNotContain("recipient@example.invalid",request.RequestUri.AbsoluteUri,StringComparison.Ordinal);
            if(variation=="uncertain")throw new HttpRequestException("fixture response lost");
            return Task.FromResult(Reply(variation switch
            {
                "extension-denied"=>HttpStatusCode.Forbidden,
                "extension-conflict"=>HttpStatusCode.Conflict,
                "extension-missing"=>HttpStatusCode.NotFound,
                _=>HttpStatusCode.NoContent
            }));
        }));
        var target=new RecoveryDispatchTarget(
            variation=="wrong-realm"?Issuer.Replace("/business","/platform-admin",StringComparison.Ordinal):Issuer,
            variation=="wrong-subject"?"not-a-provider-subject":subject,
            "recipient@example.invalid",variation=="wrong-credential"?Guid.Empty:credential);
        Assert.Equal(expected,(await provider.DispatchAsync(target,
            variation=="wrong-case"?Guid.Empty:recovery,permit,default)).ToString());
        Assert.Equal(calls,count);
    }

    // Profile and credential readback remains an independent, read-only
    // prerequisite. Matching the target's actual immutable approved mailbox
    // and baseline credential is enforced by the provider-side guard, not
    // by a vulnerable GET-before-PUT sequence in this adapter.
    [Theory]
    [InlineData("matching",true,3)]
    [InlineData("wrong-realm",false,0)]
    [InlineData("wrong-subject",false,2)]
    [InlineData("unverified",false,2)]
    [InlineData("disabled",false,2)]
    [InlineData("pending-action",false,2)]
    [InlineData("duplicate-password",false,3)]
    [InlineData("missing-created",false,3)]
    public async Task ExactLiveCredentialInspectionNeverMutatesProvider(string variation,bool accepted,int calls)
    {
        var subject=Guid.NewGuid().ToString("D");var credential=Guid.NewGuid();var count=0;
        var created=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        using var provider=new ProviderRecoveryDispatcher(Issuer,new string('a',64),new Handler(async(request,ct)=>
        {
            switch(++count)
            {
                case 1:
                    Assert.Equal(HttpMethod.Post,request.Method);
                    Assert.Equal(Issuer+"/protocol/openid-connect/token",request.RequestUri!.AbsoluteUri);
                    Assert.Equal("grant_type=client_credentials&scope=kc-admin-api",await request.Content!.ReadAsStringAsync(ct));
                    return Reply(HttpStatusCode.OK,new{access_token="fixture-token",token_type="Bearer"});
                case 2:
                    Assert.Equal(HttpMethod.Get,request.Method);
                    Assert.EndsWith("/admin/realms/business/users/"+subject,request.RequestUri!.AbsoluteUri);
                    return Reply(HttpStatusCode.OK,new{id=variation=="wrong-subject"?Guid.NewGuid().ToString("D"):subject,
                        email="recipient@example.invalid",emailVerified=variation!="unverified",enabled=variation!="disabled",
                        requiredActions=variation=="pending-action"?new[]{"UPDATE_PASSWORD"}:Array.Empty<string>()});
                case 3:
                    Assert.Equal(HttpMethod.Get,request.Method);
                    Assert.EndsWith("/credentials",request.RequestUri!.AbsoluteUri);
                    var item=new{id=credential,type="password",createdDate=variation=="missing-created"?0:created};
                    return Reply(HttpStatusCode.OK,variation=="duplicate-password"?new[]{item,item}:new[]{item});
                default:throw new InvalidOperationException("Unexpected provider operation.");
            }
        }));
        var observed=await provider.InspectCredentialAsync(variation=="wrong-realm"?Issuer.Replace("/business","/platform-admin",StringComparison.Ordinal):Issuer,subject,default);
        Assert.Equal(accepted,observed is not null);
        if(observed is not null)
        {
            Assert.Equal("recipient@example.invalid",observed.Email);
            Assert.Equal(credential,observed.CredentialId);
            Assert.Equal(DateTimeOffset.FromUnixTimeMilliseconds(created),observed.CreatedAt);
        }
        Assert.Equal(calls,count);
    }
}
