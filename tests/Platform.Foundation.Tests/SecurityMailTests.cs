using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class SecurityMailTests
{
    [Theory]
    [InlineData("mail.example.invalid", true)]
    [InlineData("127.0.0.1", false)]
    public void RefusesUnauthenticatedNonFixtureTransport(string host, bool fixture)
        => Assert.Throws<InvalidOperationException>(() => new SecurityMailTransport(host, 2525,
            "sender@example.invalid", null, null, fixture));

    [Theory]
    [InlineData("platform_runtime")]
    [InlineData("platform_owner_session_runtime")]
    [InlineData("platform_admin_session_runtime")]
    public void NotificationWorkerRequiresSeparateRuntime(string role)
    {
        var mail = new SecurityMailTransport("127.0.0.1", 2525, "sender@example.invalid", null, null, true);
        Assert.Throws<InvalidOperationException>(() => new IdentityNotificationWorker(
            $"Host=127.0.0.1;Database=platform_control;Username={role};Password=fixture", mail));
    }

    [Fact]
    public async Task UnknownNoticeAndInvalidRecipientDoNotDispatch()
    {
        var mail = new SecurityMailTransport("127.0.0.1", 2525, "sender@example.invalid", null, null, true);
        Assert.False(await mail.SendNoticeAsync("recipient@example.invalid", "arbitrary", Guid.NewGuid(), default));
        Assert.False(await mail.SendNoticeAsync("recipient@example.invalid\r\nBcc: other@example.invalid", "password_changed", Guid.NewGuid(), default));
    }
}
