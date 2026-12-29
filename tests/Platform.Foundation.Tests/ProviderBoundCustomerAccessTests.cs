using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class ProviderBoundCustomerAccessTests
{
    private const string Issuer="http://127.0.0.1:5081/realms/business";
    private sealed class Handler(string response):HttpMessageHandler
    {
        internal int Calls { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)
        {
            Calls++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {Content=new StringContent(response,Encoding.UTF8,"application/json")});
        }
    }

    [Theory]
    [InlineData("ordinary",false,2,1,"Claimed")]
    [InlineData("owner",true,2,1,"Claimed")]
    [InlineData("owner-low",true,1,1,"Unavailable")]
    [InlineData("wrong-auth",false,1,1,"Unavailable")]
    [InlineData("provider-inactive",false,1,1,"Denied")]
    [InlineData("unbound",false,1,0,"Denied")]
    [InlineData("wrong-org",false,1,0,"Denied")]
    [InlineData("revoked-during-check",false,2,1,"Denied")]
    [InlineData("owner-changed-during-check",false,2,1,"Denied")]
    public async Task ExactProviderAndLocalEvidenceRequired(string variation,bool owner,int resolutions,int requests,string expected)
    {
        var auth=DateTimeOffset.UtcNow.ToUnixTimeSeconds()-2;
        var context=new DefaultHttpContext();
        context.User=new ClaimsPrincipal(new ClaimsIdentity([
            new Claim("iss",Issuer),new Claim("sub","subject"),new Claim("sid","sid"),
            new Claim("auth_time",auth.ToString(System.Globalization.CultureInfo.InvariantCulture),ClaimValueTypes.Integer64)
        ],CustomerBearerAuthentication.Scheme));
        context.Request.Headers.Authorization="Bearer fixture-token";
        var org=Guid.NewGuid();
        var session=new ResolvedCustomerSession(Guid.NewGuid(),Guid.NewGuid(),org,owner);
        var data=JsonSerializer.Serialize(new {
            active=variation!="provider-inactive",iss=Issuer,sub="subject",sid="sid",
            auth_time=variation=="wrong-auth"?auth+1:auth,
            acr=variation=="owner-low"?"1":CustomerBearerAuthentication.EnrollmentMfaAcr
        });
        using var handler=new Handler(data);
        using var provider=new ProviderTokenIntrospection(Issuer,new string('a',64),handler);
        var reads=0;
        var result=await ProviderBoundCustomerAccess.ResolveAsync(context,org,(_,_,_)=>{
            reads++;
            ResolvedCustomerSession? value=variation switch {
                "unbound"=>null,
                "wrong-org"=>session with {OrganizationId=Guid.NewGuid()},
                "revoked-during-check" when reads==2=>null,
                "owner-changed-during-check" when reads==2=>session with {OwnerMfaRequired=true},
                _=>session
            };
            return Task.FromResult(value);
        },provider,default);
        Assert.Equal(expected,result.Outcome.ToString());
        Assert.Equal(resolutions,reads);
        Assert.Equal(requests,handler.Calls);
        Assert.Equal(expected=="Claimed"?session:null,result.Session);
    }
}
