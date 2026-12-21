using System.Net.Http.Headers;
using System.Text.Json;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Self-service only; no operational endpoint or administrator grant management.
internal sealed class PlatformAdministratorSessionManagement
{
    private readonly string connectionString;
    private readonly ProviderTokenIntrospection provider;
    internal PlatformAdministratorSessionManagement(string configuration, ProviderTokenIntrospection provider)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid administrator management configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_admin_management_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated administrator management runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connectionString = settings.ConnectionString;
        this.provider = provider;
    }

    internal Task<SessionManagementResult> ListAsync(HttpContext context, CancellationToken ct)
        => ExecuteAsync(context, null, ct);

    internal Task<SessionManagementResult> RevokeAsync(HttpContext context, Guid target, CancellationToken ct)
        => target == Guid.Empty ? Task.FromResult(new SessionManagementResult(CredentialSetupOutcome.Denied))
            : ExecuteAsync(context, target, ct);

    private async Task<SessionManagementResult> ExecuteAsync(HttpContext context, Guid? target, CancellationToken ct)
    {
        var actor = PlatformAdministratorAuthentication.GetVerifiedIdentity(context.User);
        if (actor is null || !CustomerAuthenticationWindow.AllowsSession(actor.AuthenticatedAt, DateTimeOffset.UtcNow) ||
            !AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(), out var header) ||
            !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(header.Parameter))
            return new(CredentialSetupOutcome.Denied);
        try
        {
            var state = await provider.CheckAdministratorAsync(header.Parameter, actor, ct);
            if (state != ProviderTokenState.Active)
                return new(state == ProviderTokenState.Inactive ? CredentialSetupOutcome.Denied : CredentialSetupOutcome.Unavailable);
            if (!CustomerAuthenticationWindow.AllowsSession(actor.AuthenticatedAt, DateTimeOffset.UtcNow))
                return new(CredentialSetupOutcome.Denied);
            await using var connection = new NpgsqlConnection(connectionString);
            await connection.OpenAsync(ct);
            await using var transaction = await connection.BeginTransactionAsync(System.Data.IsolationLevel.ReadCommitted, ct);
            await using var command = new NpgsqlCommand(target.HasValue
                ? "SELECT control.revoke_own_platform_administrator_session(@iss,@sub,@sid,@auth,@target)"
                : "SELECT control.list_own_platform_administrator_sessions(@iss,@sub,@sid,@auth)", connection, transaction);
            command.Parameters.AddWithValue("iss", NpgsqlDbType.Text, actor.Issuer);
            command.Parameters.AddWithValue("sub", NpgsqlDbType.Text, actor.Subject);
            command.Parameters.AddWithValue("sid", NpgsqlDbType.Text, actor.ProviderSessionId);
            command.Parameters.AddWithValue("auth", NpgsqlDbType.TimestampTz, actor.AuthenticatedAt.ToUniversalTime());
            if (target is Guid id) command.Parameters.AddWithValue("target", NpgsqlDbType.Uuid, id);
            var result = await command.ExecuteScalarAsync(ct);
            await transaction.CommitAsync(ct);
            if (result is Guid sessionId && sessionId != Guid.Empty)
                return new(CredentialSetupOutcome.Claimed, SessionId: sessionId);
            if (result is DBNull) return new(CredentialSetupOutcome.Denied);
            if (result is string json)
            {
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.ValueKind != JsonValueKind.Array)
                    throw new InvalidOperationException("Unexpected administrator session list shape.");
                return new(CredentialSetupOutcome.Claimed, doc.RootElement.Clone());
            }
            throw new InvalidOperationException("Unexpected administrator management result.");
        }
        catch (NpgsqlException) { return new(CredentialSetupOutcome.Unavailable); }
        catch (TimeoutException) { return new(CredentialSetupOutcome.Unavailable); }
    }
}
