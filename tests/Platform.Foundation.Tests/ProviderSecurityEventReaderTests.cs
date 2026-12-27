using System.Net;
using System.Text;
using System.Text.Json;
using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class ProviderSecurityEventReaderTests
{
    private sealed class Handler(string data,HttpStatusCode status=HttpStatusCode.OK):HttpMessageHandler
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
            Assert.Equal("/admin/realms/business/events",request.RequestUri!.AbsolutePath);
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
            "overflow"=>"["+string.Join(",",Enumerable.Repeat(first,101))+"]",
            _=>"[]"
        };
        using var h=new Handler(data,variant=="http-error"?HttpStatusCode.Forbidden:HttpStatusCode.OK);
        using var reader=new ProviderSecurityEventReader("http://127.0.0.1:5081/realms/business","realm-id",new string('a',64),h);
        var result=await reader.ReadAsync(default);
        Assert.Equal(variant=="overflow"?SecurityEventReadOutcome.Overflow:SecurityEventReadOutcome.Pending,result.Outcome);
        Assert.Empty(result.Events);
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
