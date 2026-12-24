using System.Net;
using System.Text;
using System.Text.Json;
using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class AdministratorProviderSessionTerminatorTests
{
    private const string Issuer = "http://127.0.0.1:5081/realms/platform-admin";
    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(send(request));
    }
    private static HttpResponseMessage Reply(HttpStatusCode code, object? body = null) =>
        new(code) { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };

    [Theory]
    [InlineData("matching", true, 4)]
    [InlineData("opaque-session", true, 4)]
    [InlineData("unsafe-session", false, 0)]
    [InlineData("encoded-session", false, 0)]
    [InlineData("unsafe-list-id", false, 2)]
    [InlineData("already-absent", true, 2)]
    [InlineData("wrong-realm", false, 0)]
    [InlineData("wrong-owner", false, 2)]
    [InlineData("lookup-unavailable", false, 2)]
    [InlineData("delete-unavailable", false, 3)]
    [InlineData("still-live", false, 4)]
    public async Task OnlyExactTargetIsTerminatedAndAbsenceReadBack(string variant, bool expected, int calls)
    {
        var subject = Guid.NewGuid().ToString("D");
        var sid = variant switch
        {
            "opaque-session" => "AbC_9-Xyz0123456789",
            "unsafe-session" => "../other",
            "encoded-session" => "abc%2Fother",
            _ => Guid.NewGuid().ToString("D")
        };
        var peer = variant == "unsafe-list-id" ? "bad/id" : "Another_Opaque-Session";
        var count = 0;
        using var provider = new AdministratorProviderSessionTerminator(Issuer, new string('a',64), new Handler(request =>
        {
            switch (++count)
            {
                case 1:
                    Assert.Equal(HttpMethod.Post, request.Method);
                    return Reply(HttpStatusCode.OK, new { access_token = "fixture-token", token_type = "Bearer" });
                case 2:
                case 4:
                    Assert.Equal(HttpMethod.Get, request.Method);
                    Assert.EndsWith("/users/" + subject + "/sessions", request.RequestUri!.AbsoluteUri);
                    if (variant == "lookup-unavailable") return Reply(HttpStatusCode.NotFound);
                    var rows = new List<object> { new { id = peer, userId = subject } };
                    if ((count == 2 && variant != "already-absent") || variant == "still-live")
                        rows.Add(new { id = sid, userId = variant == "wrong-owner" ? Guid.NewGuid().ToString("D") : subject });
                    return Reply(HttpStatusCode.OK, rows);
                case 3:
                    Assert.Equal(HttpMethod.Delete, request.Method);
                    Assert.EndsWith("/sessions/" + sid, request.RequestUri!.AbsoluteUri);
                    return Reply(variant == "delete-unavailable" ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.NoContent);
                default: throw new InvalidOperationException("Unexpected repeat provider mutation.");
            }
        }));
        Assert.Equal(expected, await provider.TerminateAsync(new(
            variant == "wrong-realm" ? Issuer.Replace("platform-admin", "business") : Issuer, subject, sid), default));
        Assert.Equal(calls, count);
    }
}
