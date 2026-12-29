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
    public async Task AdministrativeWriterRequiresSeparateCredentialAndRejectsCrossRealmBeforeConnecting()
    {
        const string prefix = "Host=127.0.0.1;Database=platform_control;Password=fixture-not-a-secret;Username=";
        Assert.Throws<InvalidOperationException>(() => ProviderLogoutReceiptWriter.ForAdministrator(prefix + "platform_logout_runtime"));
        Assert.Throws<InvalidOperationException>(() => new ProviderLogoutReceiptWriter(prefix + "platform_admin_logout_runtime"));
        var admin = ProviderLogoutReceiptWriter.ForAdministrator(prefix + "platform_admin_logout_runtime");
        var business = new ProviderLogoutReceiptWriter(prefix + "platform_logout_runtime");
        Assert.False(await admin.ApplyAsync(new("http://127.0.0.1:5081/realms/business", "subject", "sid", "jti"), CancellationToken.None));
        Assert.False(await business.ApplyAsync(new("http://127.0.0.1:5081/realms/platform-admin", "subject", "sid", "jti"), CancellationToken.None));
    }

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
