using Platform.Api.Modules.Authentication;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class CustomerAuthenticationWindowTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 18, 8, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData(0, true)]
    [InlineData(3600, true)]
    [InlineData(43199, true)]
    [InlineData(43200, false)]
    [InlineData(43201, false)]
    [InlineData(86400, false)]
    public void FreshTokenNeverExtendsOriginalAuthenticationWindow(int elapsedSeconds, bool expected)
    {
        var issued = Start.AddSeconds(elapsedSeconds);
        Assert.Equal(expected, CustomerAuthenticationWindow.AllowsToken(Start, issued, issued.AddMinutes(5), issued));
    }

    [Fact]
    public void TokenIssuedBeforeDeadlineCannotAuthorizeAtDeadline()
    {
        var issued = Start.AddHours(12).AddSeconds(-30);
        Assert.True(CustomerAuthenticationWindow.AllowsToken(Start, issued, issued.AddMinutes(5), Start.AddHours(12).AddSeconds(-1)));
        Assert.False(CustomerAuthenticationWindow.AllowsToken(Start, issued, issued.AddMinutes(5), Start.AddHours(12)));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(6)]
    [InlineData(11)]
    public void NoIdleTimeoutBeforeAbsoluteDeadline(int elapsedHours)
    {
        var now = Start.AddHours(elapsedHours);
        Assert.True(CustomerAuthenticationWindow.AllowsSession(Start, now));
        Assert.True(CustomerAuthenticationWindow.AllowsToken(Start, now, now.AddMinutes(5), now));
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
