using System.Net;
using System.Net.Mail;

namespace Platform.Api.Modules.Identity;

// No credential, link, recipient or message body is logged. Production requires
// authenticated SMTP with TLS; cleartext is allowed only on disposable loopback.
internal sealed class SecurityMailTransport
{
    private readonly string host;
    private readonly int port;
    private readonly MailAddress sender;
    private readonly NetworkCredential? credential;
    private readonly bool fixture;

    internal SecurityMailTransport(string host, int port, string sender, string? username,
        string? password, bool disposableLoopback = false)
    {
        if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535 ||
            (disposableLoopback ? host != "127.0.0.1" || username is not null || password is not null
                : string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password)))
            throw new InvalidOperationException("Invalid security mail configuration.");
        this.host = host;
        this.port = port;
        this.sender = Address(sender);
        fixture = disposableLoopback;
        credential = fixture ? null : new NetworkCredential(username, password);
    }

    private static MailAddress Address(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 254 || value.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)) ||
            !MailAddress.TryCreate(value, out var address) || address.Address != value || address.DisplayName.Length != 0)
            throw new InvalidOperationException("Invalid security mail address.");
        return address;
    }

    internal Task<bool> SendNoticeAsync(string email, string kind, Guid auditId, CancellationToken ct)
    {
        if (auditId == Guid.Empty) return Task.FromResult(false);
        var text = kind switch
        {
            "recovery_started" => "An administrative account recovery was started.",
            "recovery_completed" => "An administrative account recovery was completed.",
            "password_changed" => "Your account password was changed.",
            "recovery_contact_changed" => "Your account recovery contact was changed.",
            "provider_account_changed" => "An administrative change to your identity-provider account was recorded.",
            _ => null
        };
        return text is null ? Task.FromResult(false) : SendAsync(email, "SHIFT account security notice",
            text + "\nIf you did not expect this change, contact your authorized administrator.\nReference: " + auditId.ToString("D"), ct);
    }

    internal Task<bool> SendHandoffAsync(string email, CredentialSetupTicket challenge, CancellationToken ct)
    {
        if (challenge.Bytes.Length != 32) return Task.FromResult(false);
        return SendAsync(email, "SHIFT enrollment verification", "Verification code: " +
            Convert.ToHexString(challenge.Bytes) + "\nReturn this code only through the authorized enrollment process.", ct);
    }

    internal Task<bool> SendRecipientSetupAsync(string email,Guid organization,Guid request,CredentialSetupTicket challenge,CancellationToken ct)
    {
        if(organization==Guid.Empty || request==Guid.Empty || challenge.Bytes.Length!=32) return Task.FromResult(false);
        var username=$"enroll-{organization:N}-{request:N}";
        return SendAsync(email,"SHIFT private credential setup",
            "Enter this one-time code only in your own SHIFT credential setup screen. Do not share it with the verifier.\n"+
            "Organization: "+organization.ToString("D")+"\nRequest: "+request.ToString("D")+"\nUsername: "+username+
            "\nCode: "+Convert.ToHexString(challenge.Bytes)+"\nChoose your own secret. This code expires shortly.",ct);
    }

    internal Task<bool> SendInitialContactAsync(string email, CredentialSetupTicket challenge, CancellationToken ct)
    {
        if (challenge.Bytes.Length != 32) return Task.FromResult(false);
        return SendAsync(email, "SHIFT recovery contact verification", "Verification code: " +
            Convert.ToHexString(challenge.Bytes) + "\nEnter this code only in your current authorized SHIFT session.", ct);
    }

    private async Task<bool> SendAsync(string email, string subject, string body, CancellationToken ct)
    {
        try
        {
            using var message = new MailMessage(sender, Address(email)) { Subject = subject, Body = body, IsBodyHtml = false };
            using var smtp = new SmtpClient(host, port)
            {
                EnableSsl = !fixture, UseDefaultCredentials = false, Credentials = credential,
                DeliveryMethod = SmtpDeliveryMethod.Network
            };
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(20));
            await smtp.SendMailAsync(message, timeout.Token);
            return true;
        }
        catch (Exception ex) when (ex is SmtpException or IOException or InvalidOperationException or OperationCanceledException or FormatException)
        { return false; }
    }
}
