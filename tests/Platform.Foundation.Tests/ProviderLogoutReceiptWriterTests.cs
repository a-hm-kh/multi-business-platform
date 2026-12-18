using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class ProviderLogoutReceiptWriterTests
{
    [Theory]
    [InlineData("platform_runtime", "platform_control")]
    [InlineData("platform_migrator", "platform_control")]
    [InlineData("platform_bootstrap", "platform_control")]
    [InlineData("platform_logout_runtime", "other")]
    public void RejectsWrongDatabaseOrIdentity(string user, string database)
        => Assert.Throws<InvalidOperationException>(() => new ProviderLogoutReceiptWriter(
            $"Host=127.0.0.1;Database={database};Username={user};Password=fixture-not-a-secret"));

    [Fact]
    public void RejectsMalformedConfigurationWithoutEchoingIt()
    {
        var error = Assert.Throws<InvalidOperationException>(() =>
            new ProviderLogoutReceiptWriter("invalid-fixture-value"));
        Assert.DoesNotContain("invalid-fixture-value", error.Message);
    }

    [Fact]
    public void AcceptsDedicatedConfigurationWithoutConnecting()
        => Assert.NotNull(new ProviderLogoutReceiptWriter(
            "Host=127.0.0.1;Database=platform_control;Username=platform_logout_runtime;Password=fixture-not-a-secret"));
}
