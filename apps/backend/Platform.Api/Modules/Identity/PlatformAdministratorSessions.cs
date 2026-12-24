using System.Net.Http.Headers;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Local eligibility prerequisite only. No operational authorization policy or
// production route; administrative logout reconciliation and operational
// authorization still must be added before exposing this capability.
internal sealed class PlatformAdministratorSessions
{
    private readonly string connectionString;
    private readonly ProviderTokenIntrospection provider;

    internal PlatformAdministratorSessions(string configuration, ProviderTokenIntrospection provider)
    {
        var settings = new NpgsqlConnectionStringBuilder(configuration);
        if (settings.Database != "platform_control" || settings.Username != "platform_admin_session_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated administrative session runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connectionString = settings.ConnectionString;
        this.provider = provider;
    }

    internal Task<Guid?> IssueAsync(HttpContext context, CancellationToken ct) =>
        ExecuteAsync(context, "SELECT control.issue_platform_administrator_session(@iss,@sub,@sid,@auth)", ct);

    internal Task<Guid?> ResolveAsync(HttpContext context, CancellationToken ct) =>
        ExecuteAsync(context, "SELECT control.resolve_platform_administrator_session(@iss,@sub,@sid,@auth)", ct);

    internal Task<Guid?> RevokeAsync(HttpContext context, CancellationToken ct) =>
        ExecuteAsync(context, "SELECT control.revoke_platform_administrator_session(@iss,@sub,@sid,@auth)", ct, revoke: true);

    private async Task<Guid?> ExecuteAsync(HttpContext context, string sql, CancellationToken ct, bool revoke = false)
    {
        var identity = PlatformAdministratorAuthentication.GetVerifiedIdentity(context.User);
        if (identity is null || !CustomerAuthenticationWindow.AllowsSession(identity.AuthenticatedAt, DateTimeOffset.UtcNow))
            return null;
        // A valid signed token alone is not evidence that the upstream session is alive.
        // Never block a local self-revocation merely because the provider is down.
        if (!revoke)
        {
            if (!AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(), out var header) ||
                !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(header.Parameter))
                return null;
            if (await provider.CheckAdministratorAsync(header.Parameter, identity, ct) != ProviderTokenState.Active ||
                !CustomerAuthenticationWindow.AllowsSession(identity.AuthenticatedAt, DateTimeOffset.UtcNow))
                return null;
        }
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync(ct);
        await using var command = new NpgsqlCommand(sql, connection);
        command.Parameters.AddWithValue("iss", NpgsqlDbType.Text, identity.Issuer);
        command.Parameters.AddWithValue("sub", NpgsqlDbType.Text, identity.Subject);
        command.Parameters.AddWithValue("sid", NpgsqlDbType.Text, identity.ProviderSessionId);
        command.Parameters.AddWithValue("auth", NpgsqlDbType.TimestampTz, identity.AuthenticatedAt.ToUniversalTime());
        return await command.ExecuteScalarAsync(ct) is Guid id && id != Guid.Empty ? id : null;
    }
}
