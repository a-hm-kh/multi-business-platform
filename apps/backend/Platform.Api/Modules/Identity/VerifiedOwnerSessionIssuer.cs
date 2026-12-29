using System.Net.Http.Headers;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Owner-specific sign-in eligibility only, not owner role or branch authority.
// No production route or owner designation capability is provided here.
internal sealed class VerifiedOwnerSessionIssuer
{
    private readonly string connectionString;
    private readonly ProviderTokenIntrospection provider;
    internal VerifiedOwnerSessionIssuer(string configuration, ProviderTokenIntrospection provider)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid owner session configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_owner_session_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated owner session runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connectionString = settings.ConnectionString;
        this.provider = provider;
    }

    internal async Task<SessionManagementResult> IssueAsync(HttpContext context, Guid organization, CancellationToken ct)
    {
        var actor = CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
        if (organization == Guid.Empty || actor is null || !CustomerBearerAuthentication.HasOwnerMfa(context.User, DateTimeOffset.UtcNow) ||
            !AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(), out var header) ||
            !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(header.Parameter))
            return new(CredentialSetupOutcome.Denied);
        try
        {
            var state = await provider.CheckOwnerAsync(header.Parameter, actor, ct);
            if (state != ProviderTokenState.Active)
                return new(state == ProviderTokenState.Inactive ? CredentialSetupOutcome.Denied : CredentialSetupOutcome.Unavailable);
            if (!CustomerBearerAuthentication.HasOwnerMfa(context.User, DateTimeOffset.UtcNow))
                return new(CredentialSetupOutcome.Denied);
            await using var connection = new NpgsqlConnection(connectionString);
            await connection.OpenAsync(ct);
            await using var transaction = await connection.BeginTransactionAsync(System.Data.IsolationLevel.ReadCommitted, ct);
            await using var command = new NpgsqlCommand("SELECT control.issue_owner_customer_session(@iss,@sub,@sid,@org,@auth)", connection, transaction);
            command.Parameters.AddWithValue("iss", NpgsqlDbType.Text, actor.Issuer);
            command.Parameters.AddWithValue("sub", NpgsqlDbType.Text, actor.Subject);
            command.Parameters.AddWithValue("sid", NpgsqlDbType.Text, actor.ProviderSessionId);
            command.Parameters.AddWithValue("org", NpgsqlDbType.Uuid, organization);
            command.Parameters.AddWithValue("auth", NpgsqlDbType.TimestampTz, actor.AuthenticatedAt.ToUniversalTime());
            var result = await command.ExecuteScalarAsync(ct);
            await transaction.CommitAsync(ct);
            return result is Guid id && id != Guid.Empty
                ? new(CredentialSetupOutcome.Claimed, SessionId: id) : new(CredentialSetupOutcome.Denied);
        }
        catch (NpgsqlException) { return new(CredentialSetupOutcome.Unavailable); }
        catch (TimeoutException) { return new(CredentialSetupOutcome.Unavailable); }
    }
}
