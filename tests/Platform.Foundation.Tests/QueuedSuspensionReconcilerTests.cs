using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class QueuedSuspensionReconcilerTests
{
    [Theory]
    [InlineData("platform_runtime")]
    [InlineData("platform_suspension_reconciliation_runtime")]
    [InlineData("platform_expired_enablement_runtime")]
    [InlineData("platform_recovery_dispatch_runtime")]
    public void AutomaticSuspensionRequiresSeparateDatabaseCapability(string role)
    {
        using var provider = new ProviderEnrollmentProvisioner("http://127.0.0.1:5081/realms/business", new string('a',64));
        Assert.Throws<InvalidOperationException>(() => new QueuedSuspensionReconciler(
            $"Host=127.0.0.1;Database=platform_control;Username={role};Password=fixture", provider));
    }
}
