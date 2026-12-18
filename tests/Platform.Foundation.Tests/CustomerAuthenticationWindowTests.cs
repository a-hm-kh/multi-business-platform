using Platform.Api.Modules.Authentication;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class CustomerAuthenticationWindowTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 18, 8, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData(0, true)]
    [InlineData(1800, true)]
    [InlineData(21600, true)]
    [InlineData(43199, true)]
    [InlineData(43200, false)]
    [InlineData(43201, false)]
    [InlineData(-1, false)]
    public void AbsoluteLimitDoesNotDependOnActivity(int seconds, bool expected)
        => Assert.Equal(expected, CustomerAuthenticationWindow.IsSessionCurrent(Start, Start.AddSeconds(seconds)));

    [Fact]
    public void RefreshedTokenCannotExtendAbsoluteLimit()
    {
        var issued = Start.AddHours(12).AddMinutes(-1);
        var expires = issued.AddMinutes(5);
        Assert.True(CustomerAuthenticationWindow.AllowsToken(Start, issued, expires, Start.AddHours(12).AddSeconds(-1)));
        Assert.False(CustomerAuthenticationWindow.AllowsToken(Start, issued, expires, Start.AddHours(12)));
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
