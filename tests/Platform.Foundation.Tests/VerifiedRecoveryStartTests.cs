using Platform.Api.Modules.Identity;
using Platform.Api.Modules.Authentication;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class VerifiedRecoveryStartTests
{
    [Theory]
    [InlineData("platform_runtime")]
    [InlineData("platform_recovery_dispatch_runtime")]
    [InlineData("platform_recovery_completion_runtime")]
    [InlineData("platform_admin_session_runtime")]
    public void StartRequiresSeparateDatabaseCapability(string role)
    {
        using var provider = new ProviderRecoveryDispatcher("http://127.0.0.1:5081/realms/business", new string('a',64));
        using var actor = ProviderTokenIntrospection.ForAdministrator("http://127.0.0.1:5081/realms/platform-admin", new string('b',64));
        Assert.Throws<InvalidOperationException>(() => new VerifiedRecoveryStart(
            $"Host=127.0.0.1;Database=platform_control;Username={role};Password=fixture", provider, actor));
    }
}
