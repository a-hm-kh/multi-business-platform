using System.Net.Http.Headers;
using System.Security.Cryptography;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Trusted development adapter only. No public registration, address change,
// or recovery bypass. The destination comes exclusively from the preapproved
// candidate, never the request. Raw code goes only to SMTP.
internal sealed class VerifiedInitialSecurityContact
{
    private readonly string connection;
    private readonly ProviderTokenIntrospection provider;
    private readonly SecurityMailTransport mail;

    internal VerifiedInitialSecurityContact(string configuration, ProviderTokenIntrospection provider, SecurityMailTransport mail)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid contact proof configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_contact_proof_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated contact proof runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connection = settings.ConnectionString;
        this.provider = provider;
        this.mail = mail;
    }

    private sealed record Actor(string Issuer, string Subject, string Sid, DateTimeOffset Auth, bool Mfa,
        string Token, VerifiedExternalIdentity? Customer, VerifiedPlatformAdministratorIdentity? Admin);

    private static Actor? ReadActor(HttpContext context)
    {
        var customer = CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
        var admin = PlatformAdministratorAuthentication.GetVerifiedIdentity(context.User);
        if ((customer is null) == (admin is null) ||
            !AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(), out var header) ||
            !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(header.Parameter))
            return null;
        var auth = customer?.AuthenticatedAt ?? admin!.AuthenticatedAt;
        var now = DateTimeOffset.UtcNow;
        if (auth > now || now-auth >= TimeSpan.FromMinutes(5)) return null;
        return new(customer?.Issuer ?? admin!.Issuer, customer?.Subject ?? admin!.Subject,
            customer?.ProviderSessionId ?? admin!.ProviderSessionId, auth,
            admin is not null || CustomerBearerAuthentication.HasEnrollmentMfa(context.User, now),
            header.Parameter, customer, admin);
    }

    private Task<ProviderTokenState> CheckAsync(Actor a, CancellationToken ct) => a.Admin is not null
        ? provider.CheckAdministratorAsync(a.Token, a.Admin, ct)
        : provider.CheckRecoveryAsync(a.Token, a.Customer!, a.Mfa, ct);

    private async Task<object?> ExecuteAsync(string function, Guid candidate, Actor actor, byte[] digest, CancellationToken ct)
    {
        await using var db = new NpgsqlConnection(connection);
        await db.OpenAsync(ct);
        // All function names are private constants selected by the adapter.
        await using var command = new NpgsqlCommand("SELECT control." + function + "(@id,@iss,@sub,@sid,@auth,@mfa,@digest)", db);
        command.Parameters.AddWithValue("id", NpgsqlDbType.Uuid, candidate);
        command.Parameters.AddWithValue("iss", NpgsqlDbType.Text, actor.Issuer);
        command.Parameters.AddWithValue("sub", NpgsqlDbType.Text, actor.Subject);
        command.Parameters.AddWithValue("sid", NpgsqlDbType.Text, actor.Sid);
        command.Parameters.AddWithValue("auth", NpgsqlDbType.TimestampTz, actor.Auth.ToUniversalTime());
        command.Parameters.AddWithValue("mfa", NpgsqlDbType.Boolean, actor.Mfa);
        command.Parameters.AddWithValue("digest", NpgsqlDbType.Bytea, digest);
        return await command.ExecuteScalarAsync(ct);
    }

    internal async Task<CredentialSetupOutcome> IssueAsync(HttpContext context, Guid candidate, CancellationToken ct)
    {
        if (candidate == Guid.Empty || ReadActor(context) is not { } actor) return CredentialSetupOutcome.Denied;
        using var ticket = new CredentialSetupTicket(RandomNumberGenerator.GetBytes(32));
        var digest = SHA256.HashData(ticket.Bytes);
        try
        {
            var state = await CheckAsync(actor, ct);
            if (state != ProviderTokenState.Active) return Outcome(state);
            if (await ExecuteAsync("issue_initial_contact_challenge", candidate, actor, digest, ct) is not string email)
                return CredentialSetupOutcome.Denied;
            // A committed intent cannot be replayed, even after an uncertain
            // SMTP response or provider outage. No raw code leaves this method.
            if (!await mail.SendInitialContactAsync(email, ticket, ct)) return CredentialSetupOutcome.Unavailable;
            state = await CheckAsync(actor, ct);
            if (state != ProviderTokenState.Active) return Outcome(state);
            return await ExecuteAsync("ack_initial_contact_delivery", candidate, actor, digest, ct) is true
                ? CredentialSetupOutcome.Issued : CredentialSetupOutcome.Denied;
        }
        catch (Exception ex) when (ex is NpgsqlException or TimeoutException or OperationCanceledException)
        { return CredentialSetupOutcome.Unavailable; }
        finally { CryptographicOperations.ZeroMemory(digest); }
    }

    internal async Task<CredentialSetupOutcome> ConfirmAsync(HttpContext context, Guid candidate, CredentialSetupTicket returned, CancellationToken ct)
    {
        if (candidate == Guid.Empty || returned.Bytes.Length != 32 || ReadActor(context) is not { } actor)
            return CredentialSetupOutcome.Denied;
        var digest = SHA256.HashData(returned.Bytes);
        try
        {
            var state = await CheckAsync(actor, ct);
            if (state != ProviderTokenState.Active) return Outcome(state);
            return await ExecuteAsync("confirm_initial_contact_challenge", candidate, actor, digest, ct) is true
                ? CredentialSetupOutcome.Claimed : CredentialSetupOutcome.Denied;
        }
        catch (Exception ex) when (ex is NpgsqlException or TimeoutException or OperationCanceledException)
        { return CredentialSetupOutcome.Unavailable; }
        finally { CryptographicOperations.ZeroMemory(digest); }
    }
    private static CredentialSetupOutcome Outcome(ProviderTokenState state) => state == ProviderTokenState.Inactive
        ? CredentialSetupOutcome.Denied : CredentialSetupOutcome.Unavailable;
}
