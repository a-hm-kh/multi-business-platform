using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Platform.Api.Modules.Authentication;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class CustomerBearerAuthenticationTests : IDisposable
{
    private const string Issuer = "http://127.0.0.1:5081/realms/business";
    private readonly RSA signingRsa = RSA.Create(2048);
    private readonly RSA otherRsa = RSA.Create(2048);

    private async Task<WebApplication> CreateServer(string? authority = Issuer)
    {
        var key = new RsaSecurityKey(signingRsa) { KeyId = "test-key" };
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Development" });
        builder.WebHost.UseTestServer();
        builder.Services.AddCustomerBearerAuthentication(authority);
        builder.Services.PostConfigure<JwtBearerOptions>(CustomerBearerAuthentication.Scheme, options =>
        {
            var configuration = new OpenIdConnectConfiguration { Issuer = Issuer };
            configuration.SigningKeys.Add(key);
            options.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(configuration);
        });
        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/identity-test", async (HttpContext context) =>
        {
            var identity = CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
            await context.Response.WriteAsync(identity is not null &&
                context.User.FindAll("role").Count() == 0 &&
                context.User.FindAll("organization").Count() == 0 &&
                identity.Subject == "test-subject" && identity.ProviderSessionId == "test-session"
                    ? "verified-identity-only" : "unexpected-identity");
        }).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapGet("/unclassified", () => "must not be accessible");
        app.MapGet("/bare-authorization", () => "must not be accessible").RequireAuthorization();
        app.MapGet("/public", () => "public").AllowAnonymous();
        await app.StartAsync();
        return app;
    }

    private string Token(string variation = "valid")
    {
        var now = DateTime.UtcNow;
        var claims = new Dictionary<string, object>
        {
            ["sub"] = "test-subject",
            ["auth_time"] = new DateTimeOffset(now.AddHours(-2)).ToUnixTimeSeconds(),
            ["sid"] = "test-session",
            ["typ"] = "Bearer",
            ["azp"] = CustomerBearerAuthentication.NativeClient,
            ["role"] = "admin",
            ["organization"] = "untrusted-hint"
        };
        switch (variation)
        {
            case "no-auth-time": claims.Remove("auth_time"); break;
            case "bad-auth-time": claims["auth_time"] = "invalid"; break;
            case "duplicate-auth-time": claims["auth_time"] = new[] { 1L, 2L }; break;
            case "future-auth-time": claims["auth_time"] = new DateTimeOffset(now.AddMinutes(2)).ToUnixTimeSeconds(); break;
            case "auth-after-iat": claims["auth_time"] = new DateTimeOffset(now).ToUnixTimeSeconds(); break;
            case "old-auth-time": claims["auth_time"] = new DateTimeOffset(now.AddHours(-72)).ToUnixTimeSeconds(); break;
            case "no-sub": claims.Remove("sub"); break;
            case "no-sid": claims.Remove("sid"); break;
            case "blank-sub": claims["sub"] = " "; break;
            case "wrong-type": claims["typ"] = "ID"; break;
            case "no-type": claims.Remove("typ"); break;
            case "wrong-client": claims["azp"] = "other-client"; break;
            case "no-client": claims.Remove("azp"); break;
            case "duplicate-sub": claims["sub"] = new[] { "test-subject", "other-subject" }; break;
        }
        var key = new RsaSecurityKey(variation == "wrong-key" ? otherRsa : signingRsa) { KeyId = "test-key" };
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = variation == "wrong-issuer" ? Issuer.Replace("business", "platform-admin") : Issuer,
            Audience = variation == "wrong-audience" ? "another-api" :
                variation == "audience-slash" ? CustomerBearerAuthentication.Audience + "/" : CustomerBearerAuthentication.Audience,
            Claims = claims,
            IssuedAt = variation == "expired" ? now.AddMinutes(-5) : now.AddMinutes(-1),
            NotBefore = variation == "future" ? now.AddMinutes(2) : now.AddMinutes(-5),
            Expires = variation == "expired" ? now.AddMinutes(-2) : now.AddMinutes(variation == "long-token" ? 5 : 4),
            SigningCredentials = variation == "unsigned" ? null :
                new SigningCredentials(key, variation == "wrong-algorithm" ? SecurityAlgorithms.RsaSha512 : SecurityAlgorithms.RsaSha256)
        });
    }

    private static async Task<HttpResponseMessage> Get(HttpClient client, string path, string? token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await client.SendAsync(request);
    }

    [Theory]
    [InlineData("valid")]
    public async Task ValidTokenExposesOnlyNormalizedIdentity(string variation)
    {
        await using var server = await CreateServer();
        using var client = server.GetTestClient();
        using var response = await Get(client, "/identity-test", Token(variation));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("verified-identity-only", await response.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData("old-auth-time")]
    [InlineData("no-auth-time")]
    [InlineData("bad-auth-time")]
    [InlineData("duplicate-auth-time")]
    [InlineData("future-auth-time")]
    [InlineData("auth-after-iat")]
    [InlineData("long-token")]
    [InlineData("wrong-key")]
    [InlineData("wrong-issuer")]
    [InlineData("wrong-audience")]
    [InlineData("audience-slash")]
    [InlineData("expired")]
    [InlineData("future")]
    [InlineData("unsigned")]
    [InlineData("wrong-algorithm")]
    [InlineData("no-sub")]
    [InlineData("blank-sub")]
    [InlineData("duplicate-sub")]
    [InlineData("no-sid")]
    [InlineData("wrong-type")]
    [InlineData("no-type")]
    [InlineData("wrong-client")]
    [InlineData("no-client")]
    public async Task InvalidTokensAreRejected(string variation)
    {
        await using var server = await CreateServer();
        using var client = server.GetTestClient();
        using var response = await Get(client, "/identity-test", Token(variation));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task MissingAndMalformedTokensAreRejected()
    {
        await using var server = await CreateServer();
        using var client = server.GetTestClient();
        using var missing = await Get(client, "/identity-test", null);
        using var malformed = await Get(client, "/identity-test", "not-a-token");
        Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, malformed.StatusCode);
    }

    [Theory]
    [InlineData("/unclassified")]
    [InlineData("/bare-authorization")]
    public async Task VerifiedIdentityAloneNeverGrantsBusinessAccess(string path)
    {
        await using var server = await CreateServer();
        using var client = server.GetTestClient();
        using var response = await Get(client, path, Token());
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task UnconfiguredIssuerFailsClosedAndPublicRouteRemainsPublic()
    {
        await using var server = await CreateServer(null);
        using var client = server.GetTestClient();
        using var denied = await Get(client, "/identity-test", Token());
        using var allowed = await Get(client, "/public", null);
        Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
    }

    [Theory]
    [InlineData("http://example.org/realms/business")]
    [InlineData("http://127.0.0.1:5081/realms/platform-admin")]
    [InlineData("http://127.0.0.1:5081/realms/business/")]
    [InlineData("http://127.0.0.1:5081/realms/business?x=1")]
    public void InvalidDevelopmentAuthorityFailsStartup(string authority)
    {
        Assert.Throws<InvalidOperationException>(() =>
            new ServiceCollection().AddCustomerBearerAuthentication(authority));
    }

    public void Dispose()
    {
        signingRsa.Dispose();
        otherRsa.Dispose();
    }
}
