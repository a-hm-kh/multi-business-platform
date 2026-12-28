using System.Net.Http.Headers;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Independent administrator approval. Caller supplies a target ID only;
// destination is read from the exact provider profile after local preflight.
internal sealed class VerifiedInitialContactApproval
{
    private readonly string connection;
    private readonly ProviderSecurityContactReader reader;
    private readonly ProviderTokenIntrospection actorProvider;

    internal VerifiedInitialContactApproval(string configuration, ProviderSecurityContactReader reader, ProviderTokenIntrospection actorProvider)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid contact approval configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_contact_approval_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated contact approval runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connection = settings.ConnectionString;
        this.reader = reader;
        this.actorProvider = actorProvider;
    }

    internal async Task<CredentialSetupOutcome> ApproveAsync(HttpContext context, Guid candidate, string subject, CancellationToken ct)
    {
        var actor = PlatformAdministratorAuthentication.GetVerifiedIdentity(context.User);
        if (actor is null || candidate == Guid.Empty || !Guid.TryParseExact(subject, "D", out var target) || target == Guid.Empty ||
            !Fresh(actor.AuthenticatedAt) || (actor.Issuer == reader.Authority && actor.Subject == subject) ||
            !AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(), out var header) ||
            !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(header.Parameter))
            return CredentialSetupOutcome.Denied;
        try
        {
            var state = await actorProvider.CheckAdministratorAsync(header.Parameter, actor, ct);
            if (state != ProviderTokenState.Active) return Outcome(state);
            await using var db = new NpgsqlConnection(connection);
            await db.OpenAsync(ct);
            void Bind(NpgsqlCommand command)
            {
                command.Parameters.AddWithValue("actorIss", NpgsqlDbType.Text, actor.Issuer);
                command.Parameters.AddWithValue("actorSub", NpgsqlDbType.Text, actor.Subject);
                command.Parameters.AddWithValue("actorSid", NpgsqlDbType.Text, actor.ProviderSessionId);
                command.Parameters.AddWithValue("auth", NpgsqlDbType.TimestampTz, actor.AuthenticatedAt.ToUniversalTime());
                command.Parameters.AddWithValue("iss", NpgsqlDbType.Text, reader.Authority);
                command.Parameters.AddWithValue("sub", NpgsqlDbType.Text, subject);
            }
            await using (var preflight = new NpgsqlCommand("SELECT control.resolve_initial_contact_approver(@actorIss,@actorSub,@actorSid,@auth,@iss,@sub)", db))
            {
                Bind(preflight);
                if (await preflight.ExecuteScalarAsync(ct) is not Guid session || session == Guid.Empty)
                    return CredentialSetupOutcome.Denied;
            }
            string? email;
            await using (var enrolled = new NpgsqlCommand("SELECT control.resolve_enrolled_contact_email(@actorIss,@actorSub,@actorSid,@auth,@iss,@sub)", db))
            {
                Bind(enrolled);
                email = await enrolled.ExecuteScalarAsync(ct) as string;
            }
            // Existing accounts without an enrollment proof still require
            // the independent provider profile read. The database rejects
            // any different/missing bound channel for enrolled accounts.
            email ??= await reader.ReadAsync(reader.Authority, subject, ct);
            if (email is null) return CredentialSetupOutcome.Unavailable;
            state = await actorProvider.CheckAdministratorAsync(header.Parameter, actor, ct);
            if (state != ProviderTokenState.Active) return Outcome(state);
            if (!Fresh(actor.AuthenticatedAt)) return CredentialSetupOutcome.Denied;
            await using var approve = new NpgsqlCommand("SELECT control.approve_initial_security_contact(@id,@actorIss,@actorSub,@actorSid,@auth,@iss,@sub,@email)", db);
            Bind(approve);
            approve.Parameters.AddWithValue("id", NpgsqlDbType.Uuid, candidate);
            approve.Parameters.AddWithValue("email", NpgsqlDbType.Text, email);
            return await approve.ExecuteScalarAsync(ct) is true ? CredentialSetupOutcome.Claimed : CredentialSetupOutcome.Denied;
        }
        catch (Exception ex) when (ex is NpgsqlException or TimeoutException or OperationCanceledException)
        { return CredentialSetupOutcome.Unavailable; }
    }
    private static bool Fresh(DateTimeOffset original)
    {
        var now = DateTimeOffset.UtcNow;
        return original <= now && now-original < TimeSpan.FromMinutes(5);
    }
    private static CredentialSetupOutcome Outcome(ProviderTokenState state) =>
        state == ProviderTokenState.Inactive ? CredentialSetupOutcome.Denied : CredentialSetupOutcome.Unavailable;
}
