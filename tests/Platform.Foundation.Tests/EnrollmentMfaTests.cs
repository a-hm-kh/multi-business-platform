using System.Security.Claims;
using Platform.Api.Modules.Authentication;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class EnrollmentMfaTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1800000000);

    [Theory]
    [InlineData("enrollment-mfa", 0, true)]
    [InlineData("enrollment-mfa", 299, true)]
    [InlineData("enrollment-mfa", 300, false)]
    [InlineData("enrollment-mfa", 301, false)]
    [InlineData("enrollment-mfa", -1, false)]
    [InlineData("1", 0, false)]
    [InlineData("2", 0, false)]
    [InlineData("Enrollment-mfa", 0, false)]
    [InlineData("", 0, false)]
    [InlineData(null, 0, false)]
    public void RequiresExactRecentAssurance(string? acr, int ageSeconds, bool expected)
    {
        Assert.Equal(expected, CustomerBearerAuthentication.HasEnrollmentMfa(
            Principal(acr, ageSeconds), Now));
    }

    [Fact]
    public void DuplicateAssuranceIsDenied()
    {
        var principal = Principal("enrollment-mfa", 0);
        ((ClaimsIdentity)principal.Identity!).AddClaim(new Claim("acr", "enrollment-mfa"));
        Assert.False(CustomerBearerAuthentication.HasEnrollmentMfa(principal, Now));
    }

    [Fact]
    public void UnauthenticatedPrincipalCannotConferAssurance()
    {
        Assert.False(CustomerBearerAuthentication.HasEnrollmentMfa(
            new ClaimsPrincipal(new ClaimsIdentity(Principal("enrollment-mfa", 0).Claims)), Now));
    }

    private static ClaimsPrincipal Principal(string? acr, int ageSeconds)
    {
        var claims = new List<Claim>
        {
            new("iss", "http://127.0.0.1:5081/realms/business"),
            new("sub", "subject"),
            new("sid", "opaque-session"),
            new("auth_time", Now.AddSeconds(-ageSeconds).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture))
        };
        if (acr is not null) claims.Add(new Claim("acr", acr));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, CustomerBearerAuthentication.Scheme));
    }
}
