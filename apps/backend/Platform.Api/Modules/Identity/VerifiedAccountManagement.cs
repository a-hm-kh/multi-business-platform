using System.Net.Http.Headers;
using System.Text.Json;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

internal sealed record SessionManagementResult(CredentialSetupOutcome Outcome, JsonElement? Sessions = null, Guid? SessionId = null);

// Development-only server capability, not a public endpoint. Local denial is
// immediate; provider-side session revocation/reconciliation is still required.
internal sealed class VerifiedAccountManagement
{
    private readonly string connectionString;
    private readonly ProviderTokenIntrospection provider;
    internal VerifiedAccountManagement(string configuration, ProviderTokenIntrospection provider)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid account management configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_account_management_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated account management runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connectionString = settings.ConnectionString;
        this.provider = provider;
    }

    internal Task<SessionManagementResult> IssueAsync(HttpContext context, Guid organization, CancellationToken ct) =>
        ExecuteAsync(context, organization, null, false, "SELECT control.issue_ordinary_customer_session(@org,@issuer,@subject,@sid,@auth)", ct);
    internal Task<SessionManagementResult> ListManagedAsync(HttpContext context, Guid organization, Guid account, CancellationToken ct) =>
        ExecuteAsync(context, organization, account, true, "SELECT control.list_managed_customer_sessions(@org,@issuer,@subject,@sid,@target)", ct);
    internal Task<SessionManagementResult> RevokeManagedAsync(HttpContext context, Guid organization, Guid session, CancellationToken ct) =>
        ExecuteAsync(context, organization, session, true, "SELECT control.revoke_managed_customer_session(@org,@issuer,@subject,@sid,@target)", ct);
    internal Task<SessionManagementResult> ListAsync(HttpContext context, Guid organization, CancellationToken ct) =>
        ExecuteAsync(context, organization, null, false, "SELECT control.list_own_customer_sessions(@org,@issuer,@subject,@sid)", ct);
    internal Task<SessionManagementResult> RevokeAsync(HttpContext context, Guid organization, Guid session, CancellationToken ct) =>
        ExecuteAsync(context, organization, session, false, "SELECT control.revoke_own_customer_session(@org,@issuer,@subject,@sid,@target)", ct);
    internal Task<SessionManagementResult> SuspendAsync(HttpContext context, Guid organization, Guid account, CancellationToken ct) =>
        ExecuteAsync(context, organization, account, true, "SELECT control.suspend_ordinary_account(@org,@issuer,@subject,@sid,@target)", ct);

    private async Task<SessionManagementResult> ExecuteAsync(HttpContext context, Guid org, Guid? target,
        bool mfa, string sql, CancellationToken ct)
    {
        var actor = CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
        if (org == Guid.Empty || target == Guid.Empty || actor is null ||
            (mfa && !CustomerBearerAuthentication.HasEnrollmentMfa(context.User, DateTimeOffset.UtcNow)) ||
            !AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(), out var header) ||
            !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(header.Parameter))
            return new(CredentialSetupOutcome.Denied);
        try
        {
            var state = await provider.CheckAsync(header.Parameter, actor, ct);
            if (state != ProviderTokenState.Active)
                return new(state == ProviderTokenState.Inactive ? CredentialSetupOutcome.Denied : CredentialSetupOutcome.Unavailable);
            if (mfa && !CustomerBearerAuthentication.HasEnrollmentMfa(context.User, DateTimeOffset.UtcNow))
                return new(CredentialSetupOutcome.Denied);
            await using var connection = new NpgsqlConnection(connectionString);
            await connection.OpenAsync(ct);
            await using var transaction = await connection.BeginTransactionAsync(System.Data.IsolationLevel.ReadCommitted, ct);
            await using var command = new NpgsqlCommand(sql, connection, transaction);
            command.Parameters.AddWithValue("org", NpgsqlDbType.Uuid, org);
            command.Parameters.AddWithValue("issuer", NpgsqlDbType.Text, actor.Issuer);
            command.Parameters.AddWithValue("subject", NpgsqlDbType.Text, actor.Subject);
            command.Parameters.AddWithValue("sid", NpgsqlDbType.Text, actor.ProviderSessionId);
            if (target is Guid id) command.Parameters.AddWithValue("target", NpgsqlDbType.Uuid, id);
            if (sql.Contains("@auth", StringComparison.Ordinal)) command.Parameters.AddWithValue("auth", NpgsqlDbType.TimestampTz, actor.AuthenticatedAt.ToUniversalTime());
            var result = await command.ExecuteScalarAsync(ct);
            await transaction.CommitAsync(ct);
            if (result is bool accepted) return new(accepted ? CredentialSetupOutcome.Claimed : CredentialSetupOutcome.Denied);
            if (result is Guid sessionId && sessionId != Guid.Empty) return new(CredentialSetupOutcome.Claimed, SessionId: sessionId);
            if (result is DBNull) return new(CredentialSetupOutcome.Denied);
            if (result is string json)
            {
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.ValueKind != JsonValueKind.Array)
                    throw new InvalidOperationException("Unexpected session list shape.");
                return new(CredentialSetupOutcome.Claimed, doc.RootElement.Clone());
            }
            throw new InvalidOperationException("Unexpected account management result.");
        }
        catch (NpgsqlException) { return new(CredentialSetupOutcome.Unavailable); }
        catch (TimeoutException) { return new(CredentialSetupOutcome.Unavailable); }
    }
}
