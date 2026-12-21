using System.Net.Http.Headers;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Only the already authenticated target can finish the pending case. Never
// accept email, credential ID, assurance or timestamps from a request body.
internal sealed class VerifiedRecoveryCompletion
{
    private readonly string connection;
    private readonly ProviderRecoveryDispatcher provider;
    private readonly ProviderTokenIntrospection introspection;

    internal VerifiedRecoveryCompletion(string configuration, ProviderRecoveryDispatcher provider,
        ProviderTokenIntrospection introspection)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid recovery completion configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_recovery_completion_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated recovery completion runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connection = settings.ConnectionString;
        this.provider = provider;
        this.introspection = introspection;
    }

    internal async Task<CredentialSetupOutcome> CompleteAsync(HttpContext context, Guid recovery, CancellationToken ct)
    {
        var customer = CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
        var admin = PlatformAdministratorAuthentication.GetVerifiedIdentity(context.User);
        var issuer = customer?.Issuer ?? admin?.Issuer;
        var subject = customer?.Subject ?? admin?.Subject;
        var auth = customer?.AuthenticatedAt ?? admin?.AuthenticatedAt;
        if (recovery == Guid.Empty || issuer is null || issuer != provider.Authority || subject is null || auth is not { } original ||
            !Fresh(original) ||
            !AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(), out var header) ||
            !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(header.Parameter))
            return CredentialSetupOutcome.Denied;
        string token = header.Parameter;
        bool mfa = admin is not null || CustomerBearerAuthentication.HasEnrollmentMfa(context.User, DateTimeOffset.UtcNow);
        Task<ProviderTokenState> CheckAsync() => admin is not null
            ? introspection.CheckAdministratorAsync(token, admin, ct)
            : introspection.CheckRecoveryAsync(token, customer!, mfa, ct);

        try
        {
            var state = await CheckAsync();
            if (state != ProviderTokenState.Active) return Outcome(state);
            var evidence = await provider.InspectCredentialAsync(issuer, subject, ct);
            if (evidence is null) return CredentialSetupOutcome.Unavailable;
            if (evidence.CreatedAt >= original || !Fresh(original)) return CredentialSetupOutcome.Denied;
            state = await CheckAsync();
            if (state != ProviderTokenState.Active) return Outcome(state);
            if (!Fresh(original)) return CredentialSetupOutcome.Denied;
            await using var db = new NpgsqlConnection(connection);
            await db.OpenAsync(ct);
            await using var command = new NpgsqlCommand("SELECT control.complete_identity_recovery(@id,@iss,@sub,@auth,@mfa,@email,@credential,@created)", db);
            command.Parameters.AddWithValue("id", NpgsqlDbType.Uuid, recovery);
            command.Parameters.AddWithValue("iss", NpgsqlDbType.Text, issuer);
            command.Parameters.AddWithValue("sub", NpgsqlDbType.Text, subject);
            command.Parameters.AddWithValue("auth", NpgsqlDbType.TimestampTz, original.ToUniversalTime());
            command.Parameters.AddWithValue("mfa", NpgsqlDbType.Boolean, mfa);
            command.Parameters.AddWithValue("email", NpgsqlDbType.Text, evidence.Email);
            command.Parameters.AddWithValue("credential", NpgsqlDbType.Uuid, evidence.CredentialId);
            command.Parameters.AddWithValue("created", NpgsqlDbType.TimestampTz, evidence.CreatedAt.ToUniversalTime());
            return await command.ExecuteScalarAsync(ct) is true ? CredentialSetupOutcome.Claimed : CredentialSetupOutcome.Denied;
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
