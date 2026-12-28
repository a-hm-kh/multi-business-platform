using System.Net;
using System.Text;
using System.Text.Json;
using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class ProviderSecurityEventReaderTests
{
    private sealed class Handler(string data,HttpStatusCode status=HttpStatusCode.OK,bool admin=false):HttpMessageHandler
    {
        internal int Calls {get;private set;}
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)
        {
            Calls++;
            if(Calls==1)
            {
                Assert.Equal(HttpMethod.Post,request.Method);
                Assert.Equal("Basic",request.Headers.Authorization?.Scheme);
                return Task.FromResult(Json(HttpStatusCode.OK,"""{"access_token":"fixture","token_type":"Bearer"}"""));
            }
            Assert.Equal(2,Calls);
            Assert.Equal(HttpMethod.Get,request.Method);
            Assert.Equal(admin?"/admin/realms/business/admin-events":"/admin/realms/business/events",request.RequestUri!.AbsolutePath);
            Assert.Contains("max=101",request.RequestUri.Query);
            Assert.Equal("Bearer",request.Headers.Authorization?.Scheme);
            return Task.FromResult(Json(status,data));
        }
        private static HttpResponseMessage Json(HttpStatusCode status,string body)=>new(status)
        {Content=new StringContent(body,Encoding.UTF8,"application/json")};
    }
    private static string Event(string id="event-1",string realm="realm-id",string type="UPDATE_PASSWORD",string? error=null,long? time=null,string? subject=null)
        => JsonSerializer.Serialize(new { id, realmId=realm,type,userId=subject??"c1d50472-b026-449d-9ec4-97a8bc57935b",
            time=time??DateTimeOffset.UtcNow.AddSeconds(-2).ToUnixTimeMilliseconds(),error });

    [Fact]
    public async Task ExactEventDeduplicatedAndMapped()
    {
        var first=Event();
        using var h=new Handler("["+first+","+first+","+Event("event-2",type:"UPDATE_EMAIL")+"]");
        using var reader=new ProviderSecurityEventReader("http://127.0.0.1:5081/realms/business","realm-id",new string('a',64),h);
        var result=await reader.ReadAsync(default);
        Assert.Equal(SecurityEventReadOutcome.Observed,result.Outcome);
        Assert.Equal(2,result.Events.Count);
        Assert.Contains(result.Events,e=>e.Kind=="password_changed");
        Assert.Contains(result.Events,e=>e.Kind=="recovery_contact_changed");
    }

    [Theory]
    [InlineData("wrong-realm")]
    [InlineData("wrong-type")]
    [InlineData("error")]
    [InlineData("future")]
    [InlineData("missing-id")]
    [InlineData("bad-subject")]
    [InlineData("conflict")]
    [InlineData("http-error")]
    [InlineData("overflow")]
    public async Task IncompleteOrUntrustedBatchIsNotAccepted(string variant)
    {
        var first=Event();
        var data=variant switch
        {
            "wrong-realm"=>"["+Event(realm:"other")+"]",
            "wrong-type"=>"["+Event(type:"LOGIN")+"]",
            "error"=>"["+Event(error:"failure")+"]",
            "future"=>"["+Event(time:DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeMilliseconds())+"]",
            "missing-id"=>"["+Event(id:"")+"]",
            "bad-subject"=>"["+Event(subject:"not-a-uuid")+"]",
            "conflict"=>"["+first+","+Event(type:"UPDATE_EMAIL")+"]",
            "overflow"=>"["+string.Join(",",Enumerable.Repeat(first,102))+"]",
            _=>"[]"
        };
        using var h=new Handler(data,variant=="http-error"?HttpStatusCode.Forbidden:HttpStatusCode.OK);
        using var reader=new ProviderSecurityEventReader("http://127.0.0.1:5081/realms/business","realm-id",new string('a',64),h);
        var result=await reader.ReadAsync(default);
        Assert.Equal(variant=="overflow"?SecurityEventReadOutcome.Overflow:SecurityEventReadOutcome.Pending,result.Outcome);
        Assert.Empty(result.Events);
    }

    private sealed class PagedHandler(IReadOnlyList<(HttpStatusCode Status,string Body)> pages):HttpMessageHandler
    {
        internal int Calls {get;private set;}
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)
        {
            var call = Calls++;
            if (call == 0)
            {
                Assert.Equal(HttpMethod.Post,request.Method);
                return Task.FromResult(Json(HttpStatusCode.OK,"""{"access_token":"fixture","token_type":"Bearer"}"""));
            }
            Assert.InRange(call,1,pages.Count);
            Assert.Equal(HttpMethod.Get,request.Method);
            Assert.Equal("/admin/realms/business/events",request.RequestUri!.AbsolutePath);
            Assert.Contains("first="+((call-1)*100).ToString(System.Globalization.CultureInfo.InvariantCulture)+"&max=101",request.RequestUri.Query);
            Assert.Equal("Bearer",request.Headers.Authorization?.Scheme);
            var page=pages[call-1];
            return Task.FromResult(Json(page.Status,page.Body));
        }
        private static HttpResponseMessage Json(HttpStatusCode status,string body)=>new(status)
        {Content=new StringContent(body,Encoding.UTF8,"application/json")};
    }

    private static string Page(IEnumerable<string> rows)=>"["+string.Join(",",rows)+"]";

    [Theory]
    [InlineData(101)]
    [InlineData(250)]
    [InlineData(500)]
    [InlineData(501)]
    public async Task BoundedPagesUseExactOverlapAndNeverExposePartialOverflow(int count)
    {
        var now=DateTimeOffset.UtcNow.AddMinutes(-1).ToUnixTimeMilliseconds();
        var rows=Enumerable.Range(0,count).Select(i=>Event(id:"event-"+i,time:now-i)).ToArray();
        var pages=Enumerable.Range(0,Math.Min(5,(count+99)/100))
            .Select(i=>(HttpStatusCode.OK,Page(rows.Skip(i*100).Take(101)))).ToArray();
        using var handler=new PagedHandler(pages);
        using var reader=new ProviderSecurityEventReader("http://127.0.0.1:5081/realms/business","realm-id",new string('a',64),handler);
        var result=await reader.ReadAsync(default);
        Assert.Equal(count>500?SecurityEventReadOutcome.Overflow:SecurityEventReadOutcome.Observed,result.Outcome);
        Assert.Equal(count>500?0:count,result.Events.Count);
        Assert.Equal(pages.Length+1,handler.Calls);
        if (count<=500)
        {
            Assert.Equal(count,result.Events.Select(e=>e.Id).Distinct().Count());
            Assert.Equal("event-"+(count-1),result.Events[0].Id);
        }
    }

    [Theory]
    [InlineData("shifted")]
    [InlineData("empty")]
    [InlineData("changed-boundary")]
    [InlineData("duplicate-position")]
    [InlineData("http-failure")]
    public async Task InconsistentLaterPageNeverReturnsPartialEvidence(string variant)
    {
        var now=DateTimeOffset.UtcNow.AddMinutes(-1).ToUnixTimeMilliseconds();
        var rows=Enumerable.Range(0,102).Select(i=>Event(id:"event-"+i,time:now-i)).ToArray();
        var second=variant switch
        {
            "shifted"=>Page(rows.Skip(99)),
            "empty"=>"[]",
            "changed-boundary"=>Page([Event(id:"event-100",time:now-100,type:"UPDATE_EMAIL"),rows[101]]),
            "duplicate-position"=>Page([rows[100],rows[99]]),
            _=>Page(rows.Skip(100))
        };
        using var handler=new PagedHandler([(HttpStatusCode.OK,Page(rows.Take(101))),
            (variant=="http-failure"?HttpStatusCode.ServiceUnavailable:HttpStatusCode.OK,second)]);
        using var reader=new ProviderSecurityEventReader("http://127.0.0.1:5081/realms/business","realm-id",new string('a',64),handler);
        var result=await reader.ReadAsync(default);
        Assert.Equal(SecurityEventReadOutcome.Pending,result.Outcome);
        Assert.Empty(result.Events);
        Assert.Equal(3,handler.Calls);
    }

    [Theory]
    [InlineData("UPDATE","", "provider_account_changed")]
    [InlineData("ACTION","/reset-password","password_changed")]
    [InlineData("DELETE","","provider_account_changed")]
    [InlineData("UPDATE","/credentials/opaque","provider_account_changed")]
    [InlineData("CREATE","",null)]
    [InlineData("ACTION","/../other",null)]
    [InlineData("ACTION","/%2f",null)]
    public async Task AdminEventUsesExactTargetPathAndConservativeKind(string operation,string suffix,string? expected)
    {
        var subject=Guid.NewGuid().ToString("D");
        var id=Guid.NewGuid().ToString("D");
        var row=JsonSerializer.Serialize(new {id,realmId="realm-id",resourceType="USER",operationType=operation,
            resourcePath="users/"+subject+suffix,time=DateTimeOffset.UtcNow.AddSeconds(-1).ToUnixTimeMilliseconds(),
            authDetails=new {userId=Guid.NewGuid().ToString("D")},representation="ignored"});
        using var h=new Handler("["+row+"]",admin:true);
        using var reader=new ProviderSecurityEventReader("http://127.0.0.1:5081/realms/business","realm-id",new string('a',64),h,administrativeEvents:true);
        var result=await reader.ReadAsync(default);
        if(expected is null)
        {
            Assert.Equal(SecurityEventReadOutcome.Pending,result.Outcome);
            Assert.Empty(result.Events);
        }
        else
        {
            Assert.Equal(SecurityEventReadOutcome.Observed,result.Outcome);
            var e=Assert.Single(result.Events);
            Assert.Equal("admin-"+id,e.Id);
            Assert.Equal(subject,e.Subject);
            Assert.Equal(expected,e.Kind);
        }
    }

    [Theory]
    [InlineData("platform_runtime")]
    [InlineData("platform_notification_runtime")]
    [InlineData("platform_recovery_start_runtime")]
    public void DedicatedIngestCredentialRequired(string role)
    {
        using var reader=new ProviderSecurityEventReader("http://127.0.0.1:5081/realms/business","realm-id",new string('a',64));
        Assert.Throws<InvalidOperationException>(()=>new ProviderSecurityEventIngestor(
            $"Host=127.0.0.1;Database=platform_control;Username={role};Password=fixture",reader));
    }
}
