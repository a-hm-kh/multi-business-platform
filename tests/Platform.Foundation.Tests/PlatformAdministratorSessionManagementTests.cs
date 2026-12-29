using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class PlatformAdministratorSessionManagementTests
{
    [Theory]
    [InlineData("platform_runtime")]
    [InlineData("platform_admin_session_runtime")]
    [InlineData("platform_admin_logout_runtime")]
    public void RequiresSeparateManagementDatabaseCapability(string username)
    {
        using var provider = ProviderTokenIntrospection.ForAdministrator("http://127.0.0.1:5081/realms/platform-admin", new string('a',64));
        Assert.Throws<InvalidOperationException>(() => new PlatformAdministratorSessionManagement(
            $"Host=127.0.0.1;Database=platform_control;Username={username};Password=fixture-not-a-secret", provider));
    }
}
