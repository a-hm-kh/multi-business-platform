using System.Net.Http.Headers;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Short-lived, in-process evidence captured from an independently authenticated
// actor request. Do not serialize, persist or log it. This is not a public API
// token exchange or a substitute for provider liveness at the actual mutation.
internal sealed class ActivationActorEvidence
{
    internal VerifiedExternalIdentity Identity { get; }
    private readonly string token;
    private ActivationActorEvidence(VerifiedExternalIdentity identity, string token)
    {
        Identity = identity;
        this.token = token;
    }

    internal static ActivationActorEvidence? Capture(HttpContext context)
    {
        var identity = CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
        if (identity is null || !CustomerBearerAuthentication.HasEnrollmentMfa(context.User, DateTimeOffset.UtcNow)
            || !AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(), out var header)
            || !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrEmpty(header.Parameter))
            return null;
        return new(identity, header.Parameter);
    }

    internal async Task<ProviderTokenState> CheckAsync(ProviderTokenIntrospection provider, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        if (Identity.AuthenticatedAt > now || now - Identity.AuthenticatedAt >= TimeSpan.FromMinutes(5))
            return ProviderTokenState.Inactive;
        return await provider.CheckOwnerAsync(token, Identity, ct);
    }

    public override string ToString() => "[REDACTED]";
}

// Only a test harness currently transports the separately authenticated actor
// evidence. Actual delivery/consent and production access routes remain gated.
internal sealed class VerifiedLocalActivation
{
    private readonly string connectionString;
    private readonly ProviderTokenIntrospection provider;
    private readonly ProviderEnrollmentProvisioner provisioner;

    internal VerifiedLocalActivation(string configuration, ProviderTokenIntrospection provider,
        ProviderEnrollmentProvisioner provisioner)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid local activation database configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_local_activation_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated local activation runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connectionString = settings.ConnectionString;
        this.provider = provider;
        this.provisioner = provisioner;
    }

    internal async Task<CredentialSetupOutcome> ActivateAsync(HttpContext targetContext, ActivationActorEvidence? actor,
        Guid request, Guid organization, CancellationToken ct)
    {
        var target = CustomerBearerAuthentication.GetVerifiedIdentity(targetContext.User);
        if (request == Guid.Empty || organization == Guid.Empty || actor is null || target is null ||
            target.Issuer != provisioner.Authority || actor.Identity.Issuer != target.Issuer ||
            actor.Identity.Subject == target.Subject ||
            !AuthenticationHeaderValue.TryParse(targetContext.Request.Headers.Authorization.ToString(), out var header) ||
            !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(header.Parameter))
            return CredentialSetupOutcome.Denied;
        try
        {
            var gate = await CheckParticipantsAsync();
            if (gate != CredentialSetupOutcome.Claimed) return gate;
            var lookup = await QueryAsync("SELECT control.resolve_verified_local_activation_nonce(@request,@org,@issuer,@actor,@actorSid,@target,@targetSid,@auth)",
                request, organization, actor.Identity, target, null, null, ct);
            if (lookup is DBNull) return CredentialSetupOutcome.Denied;
            if (lookup is not Guid nonce || nonce == Guid.Empty) throw new InvalidOperationException("Unexpected local activation lookup result.");
            var email=await QueryAsync("SELECT control.resolve_verified_local_activation_email(@request,@org,@issuer,@actor,@actorSid,@target,@targetSid,@auth)",
                request,organization,actor.Identity,target,null,null,ct);
            if(email is not string expectedEmail) return CredentialSetupOutcome.Denied;
            var observation = await provisioner.InspectEnabledRecipientAsync(new(organization, request, nonce), ct);
            if (observation.State == ProviderProvisioningState.Unavailable) return CredentialSetupOutcome.Unavailable;
            if (observation.State != ProviderProvisioningState.EnabledRecipientObserved || observation.Subject != target.Subject ||
                observation.CredentialId is not Guid credential || credential == Guid.Empty || observation.VerifiedEmail!=expectedEmail)
                return CredentialSetupOutcome.Conflict;
            gate = await CheckParticipantsAsync();
            if (gate != CredentialSetupOutcome.Claimed) return gate;
            var result = await QueryAsync("SELECT control.activate_bound_provider_enrollment(@request,@org,@issuer,@actor,@actorSid,@target,@targetSid,@auth,@nonce,@credential,@email)",
                request, organization, actor.Identity, target, nonce, credential, ct,observation.VerifiedEmail);
            if (result is not bool accepted) throw new InvalidOperationException("Unexpected local activation result.");
            return accepted ? CredentialSetupOutcome.Claimed : CredentialSetupOutcome.Denied;
        }
        catch (NpgsqlException) { return CredentialSetupOutcome.Unavailable; }
        catch (TimeoutException) { return CredentialSetupOutcome.Unavailable; }

        async Task<CredentialSetupOutcome> CheckParticipantsAsync()
        {
            var now = DateTimeOffset.UtcNow;
            if (target.AuthenticatedAt > now || now - target.AuthenticatedAt >= TimeSpan.FromMinutes(5))
                return CredentialSetupOutcome.Denied;
            var actorState = await actor.CheckAsync(provider, ct);
            if (actorState != ProviderTokenState.Active)
                return actorState == ProviderTokenState.Unavailable ? CredentialSetupOutcome.Unavailable : CredentialSetupOutcome.Denied;
            var targetState = await provider.CheckRecoveryAsync(header.Parameter, target, false, ct);
            return targetState switch
            {
                ProviderTokenState.Active => CredentialSetupOutcome.Claimed,
                ProviderTokenState.Inactive => CredentialSetupOutcome.Denied,
                _ => CredentialSetupOutcome.Unavailable
            };
        }
    }

    private async Task<object?> QueryAsync(string sql, Guid request, Guid org, VerifiedExternalIdentity actor,
        VerifiedExternalIdentity target, Guid? nonce, Guid? credential, CancellationToken ct,string? email=null)
    {
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync(ct);
        await using var transaction = await connection.BeginTransactionAsync(System.Data.IsolationLevel.ReadCommitted, ct);
        await using var command = new NpgsqlCommand(sql, connection, transaction);
        command.Parameters.AddWithValue("request", NpgsqlDbType.Uuid, request);
        command.Parameters.AddWithValue("org", NpgsqlDbType.Uuid, org);
        command.Parameters.AddWithValue("issuer", NpgsqlDbType.Text, target.Issuer);
        command.Parameters.AddWithValue("actor", NpgsqlDbType.Text, actor.Subject);
        command.Parameters.AddWithValue("actorSid", NpgsqlDbType.Text, actor.ProviderSessionId);
        command.Parameters.AddWithValue("target", NpgsqlDbType.Text, target.Subject);
        command.Parameters.AddWithValue("targetSid", NpgsqlDbType.Text, target.ProviderSessionId);
        command.Parameters.AddWithValue("auth", NpgsqlDbType.TimestampTz, target.AuthenticatedAt.ToUniversalTime());
        if (nonce is Guid n) command.Parameters.AddWithValue("nonce", NpgsqlDbType.Uuid, n);
        if (credential is Guid c) command.Parameters.AddWithValue("credential", NpgsqlDbType.Uuid, c);
        if(email is not null) command.Parameters.AddWithValue("email",NpgsqlDbType.Text,email);
        var result = await command.ExecuteScalarAsync(ct);
        await transaction.CommitAsync(ct);
        return result;
    }
}
