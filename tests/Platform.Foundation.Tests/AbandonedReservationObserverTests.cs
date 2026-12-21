using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class AbandonedReservationObserverTests
{
    [Theory]
    [InlineData("platform_runtime")]
    [InlineData("platform_enrollment_writer")]
    [InlineData("platform_expired_enablement_runtime")]
    public void RequiresSeparateDatabaseCredential(string role)
    {
        using var provider = new ProviderEnrollmentProvisioner("http://127.0.0.1:5081/realms/business", new string('a',64));
        Assert.Throws<InvalidOperationException>(() => new AbandonedReservationObserver(
            $"Host=127.0.0.1;Database=platform_control;Username={role};Password=fixture", provider));
    }
}
