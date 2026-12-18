using System.Net;
using System.Text;
using Platform.Api.Modules.Authentication;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class ProviderTokenIntrospectionTests
{
    private const string Issuer = "http://127.0.0.1:5081/realms/business";
    private static readonly string Secret = new('a', 64);
    private static readonly VerifiedExternalIdentity Identity = new(Issuer, "subject", "session", DateTimeOffset.UnixEpoch);
    private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => send(request, cancellationToken);
    }

    [Theory]
    [InlineData(200, "{\"active\":true,\"iss\":\"http://127.0.0.1:5081/realms/business\",\"sub\":\"subject\",\"sid\":\"session\"}", "Active")]
    [InlineData(200, "{\"active\":false}", "Inactive")]
    [InlineData(200, "{\"active\":true}", "Unavailable")]
    [InlineData(200, "{\"active\":true,\"iss\":\"http://127.0.0.1:5081/realms/business\",\"sub\":\"other\",\"sid\":\"session\"}", "Unavailable")]
    [InlineData(200, "{\"active\":true,\"iss\":\"http://127.0.0.1:5081/realms/business\",\"sub\":\"subject\",\"sid\":\"other\"}", "Unavailable")]
    [InlineData(200, "{\"active\":false,\"active\":true}", "Unavailable")]
    [InlineData(200, "{\"active\":\"true\"}", "Unavailable")]
    [InlineData(200, "not json", "Unavailable")]
    [InlineData(401, "{\"active\":false}", "Unavailable")]
    [InlineData(503, "{\"active\":true}", "Unavailable")]
    [InlineData(302, "{\"active\":true}", "Unavailable")]
    public async Task OnlyExactActiveIdentityCanPass(int status, string body, string expected)
    {
        using var provider = new ProviderTokenIntrospection(Issuer, Secret, new Handler(async (request, ct) =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal(Issuer + "/protocol/openid-connect/token/introspect", request.RequestUri!.AbsoluteUri);
            Assert.Equal("Basic", request.Headers.Authorization?.Scheme);
            Assert.Equal("platform-business-api:" + Secret,
                Encoding.ASCII.GetString(Convert.FromBase64String(request.Headers.Authorization!.Parameter!)));
            Assert.Equal("token=fixture-token&token_type_hint=access_token", await request.Content!.ReadAsStringAsync(ct));
            return new HttpResponseMessage((HttpStatusCode)status)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
        }));
        Assert.Equal(expected, (await provider.CheckAsync("fixture-token", Identity, CancellationToken.None)).ToString());
    }

    [Fact]
    public async Task NetworkFailureIsUnavailableNotActiveOrInactive()
    {
        using var provider = new ProviderTokenIntrospection(Issuer, Secret,
            new Handler((_, _) => Task.FromException<HttpResponseMessage>(new HttpRequestException("fixture outage"))));
        Assert.Equal(ProviderTokenState.Unavailable, await provider.CheckAsync("fixture-token", Identity, CancellationToken.None));
    }

    [Fact]
    public async Task OversizeResponseIsUnavailable()
    {
        using var provider = new ProviderTokenIntrospection(Issuer, Secret, new Handler((_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(new string('x', 32769), Encoding.UTF8, "application/json")
            })));
        Assert.Equal(ProviderTokenState.Unavailable, await provider.CheckAsync("fixture-token", Identity, CancellationToken.None));
    }

    [Fact]
    public async Task WrongIssuerNeverSendsToken()
    {
        using var provider = new ProviderTokenIntrospection(Issuer, Secret,
            new Handler((_, _) => throw new InvalidOperationException("Unexpected network request")));
        Assert.Equal(ProviderTokenState.Inactive,
            await provider.CheckAsync("fixture-token", Identity with { Issuer = "other" }, CancellationToken.None));
    }

    [Theory]
    [InlineData("http://example.invalid/realms/business")]
    [InlineData("http://127.0.0.1:5081/realms/platform-admin")]
    [InlineData("http://127.0.0.1:5081/realms/business?other=1")]
    public void RejectsUntrustedConfiguration(string issuer)
        => Assert.Throws<InvalidOperationException>(() => new ProviderTokenIntrospection(issuer, Secret));
}
