using Platform.Api.Modules.Authentication;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class CustomerAuthenticationWindowTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 18, 8, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData(0)]
    [InlineData(12)]
    [InlineData(24)]
    [InlineData(72)]
    [InlineData(168)]
    public void FreshTokenCanFollowAnOlderAuthentication(int hours)
    {
        var issued = Start.AddHours(hours);
        Assert.True(CustomerAuthenticationWindow.AllowsToken(Start, issued, issued.AddMinutes(5), issued));
    }

    [Theory]
    [InlineData(300, true)]
    [InlineData(301, false)]
    [InlineData(0, false)]
    public void AccessTokenLifetimeIsLimited(int lifetimeSeconds, bool expected)
        => Assert.Equal(expected, CustomerAuthenticationWindow.AllowsToken(Start, Start, Start.AddSeconds(lifetimeSeconds), Start));

    [Fact]
    public void InvalidChronologyAndExactExpiryAreDenied()
    {
        Assert.False(CustomerAuthenticationWindow.AllowsToken(Start, Start.AddSeconds(-1), Start.AddMinutes(1), Start));
        Assert.False(CustomerAuthenticationWindow.AllowsToken(Start, Start.AddSeconds(1), Start.AddMinutes(1), Start));
        Assert.False(CustomerAuthenticationWindow.AllowsToken(Start, Start, Start.AddMinutes(5), Start.AddMinutes(5)));
    }
}
