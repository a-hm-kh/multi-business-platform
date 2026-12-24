using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Platform.Api.Modules.Authentication;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class ProviderLogoutValidatorTests : IDisposable
{
    private const string Issuer = "http://127.0.0.1:5081/realms/business";
    private readonly RSA signer = RSA.Create(2048);
    private readonly RSA other = RSA.Create(2048);
    private static readonly DateTimeOffset Now = new(2026, 12, 18, 12, 0, 0, TimeSpan.Zero);

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private string Token(string variation, bool administrator = false)
    {
        var claims = new Dictionary<string, object>
        {
            ["sub"] = "subject",
            ["sid"] = "session",
            ["jti"] = "event-id",
            ["events"] = new Dictionary<string, object>
            {
                [ProviderLogoutValidator.EventName] = new Dictionary<string, object>()
            }
        };
        switch (variation)
        {
            case "no-sub": claims.Remove("sub"); break;
            case "no-sid": claims.Remove("sid"); break;
            case "no-jti": claims.Remove("jti"); break;
            case "blank-sid": claims["sid"] = " "; break;
            case "array-sub": claims["sub"] = new[] { "subject", "other" }; break;
            case "numeric-sid": claims["sid"] = 123; break;
            case "nonce": claims["nonce"] = ""; break;
            case "no-events": claims.Remove("events"); break;
            case "wrong-event": claims["events"] = new Dictionary<string, object> { ["other"] = new Dictionary<string, object>() }; break;
            case "array-events": claims["events"] = new[] { ProviderLogoutValidator.EventName }; break;
            case "string-events": claims["events"] = "{}"; break;
            case "invalid-event-value": claims["events"] = new Dictionary<string, object> { [ProviderLogoutValidator.EventName] = "logout" }; break;
            case "extra-event": claims["events"] = new Dictionary<string, object> { [ProviderLogoutValidator.EventName] = new Dictionary<string, object>(), ["other"] = new Dictionary<string, object>() }; break;
            case "access-token": claims["typ"] = "Bearer"; break;
            case "id-token": claims["typ"] = "ID"; break;
            case "logout-type": claims["typ"] = "Logout"; break;
        }
        var key = new RsaSecurityKey(variation == "wrong-key" ? other : signer) { KeyId = "fixture" };
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = administrator ? Issuer.Replace("business", "platform-admin") :
                variation == "wrong-issuer" ? Issuer.Replace("business", "platform-admin") : Issuer,
            Audience = variation == "wrong-audience" ? CustomerBearerAuthentication.Audience :
                variation == "audience-slash" ? CustomerBearerAuthentication.NativeClient + "/" :
                variation == "business-audience" ? CustomerBearerAuthentication.NativeClient :
                administrator ? PlatformAdministratorAuthentication.NativeClient : CustomerBearerAuthentication.NativeClient,
            Claims = claims,
            IssuedAt = variation switch
            {
                "no-iat" => null,
                "future-iat" => Now.AddSeconds(1).UtcDateTime,
                "old-iat" => Now.AddMinutes(-5).UtcDateTime,
                _ => Now.AddSeconds(-10).UtcDateTime
            },
            Expires = variation == "no-exp" ? null :
                variation == "expired" ? Now.UtcDateTime : Now.AddMinutes(2).UtcDateTime,
            NotBefore = variation == "future-nbf" ? Now.AddSeconds(1).UtcDateTime : Now.AddMinutes(-1).UtcDateTime,
            TokenType = variation == "wrong-header-type" ? "at+jwt" :
                variation == "explicit-logout-header" ? "logout+jwt" : "JWT",
            SigningCredentials = variation == "unsigned" ? null :
                new SigningCredentials(key, variation == "wrong-algorithm" ? SecurityAlgorithms.RsaSha512 : SecurityAlgorithms.RsaSha256)
        });
    }

    private Task<VerifiedProviderLogout?> Validate(string? token, string issuer = Issuer)
        => ProviderLogoutValidator.ValidateAsync(token, issuer,
            new[] { new RsaSecurityKey(signer) { KeyId = "fixture" } }, new FixedClock());

    [Theory]
    [InlineData("valid")]
    [InlineData("logout-type")]
    [InlineData("explicit-logout-header")]
    public async Task ValidEventProducesOnlyRevocationIdentity(string variation)
    {
        var result = await Validate(Token(variation));
        Assert.Equal(new VerifiedProviderLogout(Issuer, "subject", "session", "event-id"), result);
    }

    [Theory]
    [InlineData("no-sub")]
    [InlineData("no-sid")]
    [InlineData("no-jti")]
    [InlineData("blank-sid")]
    [InlineData("array-sub")]
    [InlineData("numeric-sid")]
    [InlineData("nonce")]
    [InlineData("no-events")]
    [InlineData("wrong-event")]
    [InlineData("array-events")]
    [InlineData("string-events")]
    [InlineData("invalid-event-value")]
    [InlineData("extra-event")]
    [InlineData("access-token")]
    [InlineData("id-token")]
    [InlineData("wrong-key")]
    [InlineData("wrong-issuer")]
    [InlineData("wrong-audience")]
    [InlineData("audience-slash")]
    [InlineData("no-iat")]
    [InlineData("future-iat")]
    [InlineData("old-iat")]
    [InlineData("no-exp")]
    [InlineData("expired")]
    [InlineData("future-nbf")]
    [InlineData("wrong-header-type")]
    [InlineData("unsigned")]
    [InlineData("wrong-algorithm")]
    public async Task InvalidEventsAreDenied(string variation)
        => Assert.Null(await Validate(Token(variation)));

    [Fact]
    public async Task MalformedAndUntrustedConfigurationAreDenied()
    {
        Assert.Null(await Validate(null));
        Assert.Null(await Validate("not-a-token"));
        Assert.Null(await Validate(new string('x', 16385)));
        Assert.Null(await Validate(Token("valid"), "http://example.invalid/realms/business"));
        Assert.Null(await Validate(Token("valid"), Issuer.Replace("business", "platform-admin")));
    }

    [Theory]
    [InlineData("valid", true)]
    [InlineData("business-audience", false)]
    [InlineData("wrong-audience", false)]
    [InlineData("wrong-key", false)]
    [InlineData("old-iat", false)]
    [InlineData("nonce", false)]
    [InlineData("no-sid", false)]
    public async Task AdministrativeLogoutRequiresSeparateRealmAndNativeAudience(string variation, bool accepted)
    {
        var admin = Issuer.Replace("business", "platform-admin");
        var keys = new[] { new RsaSecurityKey(signer) { KeyId = "fixture" } };
        var token = Token(variation, administrator: true);
        var verified = await ProviderLogoutValidator.ValidateAdministratorAsync(token, admin, keys, new FixedClock());
        Assert.Equal(accepted, verified is not null);
        Assert.Null(await Validate(token));
        Assert.Null(await ProviderLogoutValidator.ValidateAdministratorAsync(Token("valid"), Issuer, keys, new FixedClock()));
    }

    public void Dispose()
    {
        signer.Dispose();
        other.Dispose();
    }
}
