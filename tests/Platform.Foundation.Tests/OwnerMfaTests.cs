using System.Security.Claims;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class OwnerMfaTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1800000000);

    [Theory]
    [InlineData("enrollment-mfa", 0, true)]
    [InlineData("enrollment-mfa", 300, true)]
    [InlineData("enrollment-mfa", 43199, true)]
    [InlineData("enrollment-mfa", 43200, false)]
    [InlineData("enrollment-mfa", -1, false)]
    [InlineData("1", 0, false)]
    [InlineData(null, 0, false)]
    public void OwnerAssuranceUsesOriginalAbsoluteWindowNotStepUpTimeout(string? acr, int age, bool allowed)
    {
        var claims = new List<Claim>
        {
            new("iss", "http://127.0.0.1:5081/realms/business"),
            new("sub", "owner"), new("sid", "session"),
            new("auth_time", Now.AddSeconds(-age).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture))
        };
        if (acr is not null) claims.Add(new("acr", acr));
        var identity = new ClaimsIdentity(claims, CustomerBearerAuthentication.Scheme);
        var principal = new ClaimsPrincipal(identity);
        Assert.Equal(allowed, CustomerBearerAuthentication.HasOwnerMfa(principal, Now));
        identity.AddClaim(new("acr", "enrollment-mfa"));
        if (acr is not null) Assert.False(CustomerBearerAuthentication.HasOwnerMfa(principal, Now));
    }

    [Theory]
    [InlineData("platform_runtime")]
    [InlineData("platform_admin_session_runtime")]
    [InlineData("platform_account_management_runtime")]
    public void OwnerIssuerRequiresSeparateDatabaseCapability(string username)
    {
        using var provider = new ProviderTokenIntrospection("http://127.0.0.1:5081/realms/business", new string('a',64));
        Assert.Throws<InvalidOperationException>(() => new VerifiedOwnerSessionIssuer(
            $"Host=127.0.0.1;Database=platform_control;Username={username};Password=fixture-not-a-secret", provider));
    }
}
