using System.Net;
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

    [Theory]
    [InlineData("matching", "Accepted", 4)]
    [InlineData("wrong-realm", "Denied", 0)]
    [InlineData("wrong-address", "Denied", 2)]
    [InlineData("unverified", "Denied", 2)]
    [InlineData("wrong-credential", "Denied", 3)]
    [InlineData("uncertain", "Unavailable", 4)]
    public async Task OnlyExactVerifiedProfileAndCredentialReachOneDispatch(string variation, string expected, int calls)
    {
        var subject = Guid.NewGuid().ToString("D");
        var credential = Guid.NewGuid();
        var count = 0;
        using var provider = new ProviderRecoveryDispatcher(Issuer, new string('a',64), new Handler(async (request, ct) =>
        {
            switch (++count)
            {
                case 1:
                    Assert.Equal(HttpMethod.Post, request.Method);
                    Assert.Equal(Issuer + "/protocol/openid-connect/token", request.RequestUri!.AbsoluteUri);
                    Assert.Equal("grant_type=client_credentials&scope=kc-admin-api", await request.Content!.ReadAsStringAsync(ct));
                    return Reply(HttpStatusCode.OK, new { access_token = "fixture-token", token_type = "Bearer" });
                case 2:
                    Assert.Equal(HttpMethod.Get, request.Method);
                    Assert.EndsWith("/admin/realms/business/users/" + subject, request.RequestUri!.AbsoluteUri);
                    return Reply(HttpStatusCode.OK, new { id = subject, email = variation == "wrong-address" ? "other@example.invalid" : "recipient@example.invalid",
                        emailVerified = variation != "unverified", enabled = true });
                case 3:
                    Assert.Equal(HttpMethod.Get, request.Method);
                    Assert.EndsWith("/credentials", request.RequestUri!.AbsoluteUri);
                    return Reply(HttpStatusCode.OK, new[] { new { id = variation == "wrong-credential" ? Guid.NewGuid() : credential, type = "password" } });
                case 4:
                    Assert.Equal(HttpMethod.Put, request.Method);
                    Assert.EndsWith("/execute-actions-email?client_id=business-native&lifespan=900", request.RequestUri!.AbsoluteUri);
                    Assert.Equal("[\"UPDATE_PASSWORD\"]", await request.Content!.ReadAsStringAsync(ct));
                    if (variation == "uncertain") throw new HttpRequestException("fixture response lost");
                    return Reply(HttpStatusCode.NoContent);
                default: throw new InvalidOperationException("Unexpected repeat dispatch.");
            }
        }));
        Assert.Equal(expected, (await provider.DispatchAsync(new(
            variation == "wrong-realm" ? Issuer.Replace("/business", "/platform-admin") : Issuer,
            subject, "recipient@example.invalid", credential), default)).ToString());
        Assert.Equal(calls, count);
    }
}
