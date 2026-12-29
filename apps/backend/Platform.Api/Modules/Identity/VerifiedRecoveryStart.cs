using System.Net.Http.Headers;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Dedicated, scoped start capability. Provider credentials and verified
// contact are server readback only, never accepted from the request.
internal sealed class VerifiedRecoveryStart
{
    private readonly string connection;
    private readonly ProviderRecoveryDispatcher provider;
    private readonly ProviderTokenIntrospection actorProvider;

    internal VerifiedRecoveryStart(string configuration, ProviderRecoveryDispatcher provider, ProviderTokenIntrospection actorProvider)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid recovery start configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_recovery_start_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated recovery start runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connection = settings.ConnectionString;
        this.provider = provider;
        this.actorProvider = actorProvider;
    }

    internal async Task<CredentialSetupOutcome> BeginAsync(HttpContext context, Guid recovery, string subject, CancellationToken ct)
    {
        var actor = PlatformAdministratorAuthentication.GetVerifiedIdentity(context.User);
        if (actor is null || recovery == Guid.Empty || !Guid.TryParseExact(subject, "D", out var target) || target == Guid.Empty ||
            !Fresh(actor.AuthenticatedAt) || (actor.Issuer == provider.Authority && actor.Subject == subject) ||
            !AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(), out var header) ||
            !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(header.Parameter))
            return CredentialSetupOutcome.Denied;
        try
        {
            var state = await actorProvider.CheckAdministratorAsync(header.Parameter, actor, ct);
            if (state != ProviderTokenState.Active) return Outcome(state);
            if (!Fresh(actor.AuthenticatedAt)) return CredentialSetupOutcome.Denied;
            await using var db = new NpgsqlConnection(connection);
            await db.OpenAsync(ct);
            void Bind(NpgsqlCommand command)
            {
                command.Parameters.AddWithValue("actorIss", NpgsqlDbType.Text, actor.Issuer);
                command.Parameters.AddWithValue("actorSub", NpgsqlDbType.Text, actor.Subject);
                command.Parameters.AddWithValue("actorSid", NpgsqlDbType.Text, actor.ProviderSessionId);
                command.Parameters.AddWithValue("auth", NpgsqlDbType.TimestampTz, actor.AuthenticatedAt.ToUniversalTime());
                command.Parameters.AddWithValue("iss", NpgsqlDbType.Text, provider.Authority);
                command.Parameters.AddWithValue("sub", NpgsqlDbType.Text, subject);
            }
            // No provider metadata reads for a target outside the local grant.
            string email;
            await using (var preflight = new NpgsqlCommand("SELECT control.resolve_recovery_start_target(@actorIss,@actorSub,@actorSid,@auth,@iss,@sub)", db))
            {
                Bind(preflight);
                if (await preflight.ExecuteScalarAsync(ct) is not string destination || string.IsNullOrWhiteSpace(destination))
                    return CredentialSetupOutcome.Denied;
                email = destination;
            }
            var evidence = await provider.InspectCredentialAsync(provider.Authority, subject, ct);
            if (evidence is null) return CredentialSetupOutcome.Unavailable;
            if (evidence.Email != email) return CredentialSetupOutcome.Denied;
            state = await actorProvider.CheckAdministratorAsync(header.Parameter, actor, ct);
            if (state != ProviderTokenState.Active) return Outcome(state);
            if (!Fresh(actor.AuthenticatedAt)) return CredentialSetupOutcome.Denied;
            await using var begin = new NpgsqlCommand("SELECT control.begin_verified_identity_recovery(@id,@actorIss,@actorSub,@actorSid,@auth,@iss,@sub,@email,@baseline)", db);
            Bind(begin);
            begin.Parameters.AddWithValue("id", NpgsqlDbType.Uuid, recovery);
            begin.Parameters.AddWithValue("email", NpgsqlDbType.Text, evidence.Email);
            begin.Parameters.AddWithValue("baseline", NpgsqlDbType.Uuid, evidence.CredentialId);
            return await begin.ExecuteScalarAsync(ct) is true ? CredentialSetupOutcome.Claimed : CredentialSetupOutcome.Denied;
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
