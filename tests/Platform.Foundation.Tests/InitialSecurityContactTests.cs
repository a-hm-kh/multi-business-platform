using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class InitialSecurityContactTests
{
    [Theory]
    [InlineData("platform_runtime")]
    [InlineData("platform_recovery_start_runtime")]
    [InlineData("platform_notification_runtime")]
    public void ContactProofRequiresDedicatedDatabaseRole(string role)
    {
        using var provider = new ProviderTokenIntrospection("http://127.0.0.1:5081/realms/business", new string('a',64));
        var mail = new SecurityMailTransport("127.0.0.1",2525,"sender@example.invalid",null,null,true);
        Assert.Throws<InvalidOperationException>(() => new VerifiedInitialSecurityContact(
            $"Host=127.0.0.1;Database=platform_control;Username={role};Password=fixture", provider, mail));
    }

    [Fact]
    public async Task InvalidContactCodeCannotSendMail()
    {
        var mail = new SecurityMailTransport("127.0.0.1",2525,"sender@example.invalid",null,null,true);
        using var shortTicket = new CredentialSetupTicket(new byte[31]);
        Assert.False(await mail.SendInitialContactAsync("recipient@example.invalid",shortTicket,default));
        using var ticket = new CredentialSetupTicket(new byte[32]);
        Assert.False(await mail.SendInitialContactAsync("recipient@example.invalid\r\nBcc: other@example.invalid",ticket,default));
    }
}
