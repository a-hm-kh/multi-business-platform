using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

// Explicit incident-only capability, not a cursor, polling heartbeat or
// automatic release. A trusted operator supplies an independent evidence ID.
// No provider read credential or ordinary runtime can invoke this operation.
internal sealed class ProviderEventGapQuarantine
{
    private readonly string connection;
    internal ProviderEventGapQuarantine(string configuration)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings=new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid gap quarantine configuration."); }
        if (settings.Database!="platform_control" || settings.Username!="platform_security_gap_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated gap quarantine runtime required.");
        settings.Enlist=false;
        settings.IncludeErrorDetail=false;
        settings.PersistSecurityInfo=false;
        settings.Timeout=10;
        settings.CommandTimeout=30;
        connection=settings.ConnectionString;
    }

    internal async Task<bool> QuarantineAsync(string issuer,Guid evidence,string reason,CancellationToken ct)
    {
        if (!Uri.TryCreate(issuer,UriKind.Absolute,out var uri) || uri.Scheme!="http" || uri.Host!="127.0.0.1" ||
            uri.AbsolutePath is not ("/realms/business" or "/realms/platform-admin") ||
            uri.UserInfo.Length!=0 || uri.Query.Length!=0 || uri.Fragment.Length!=0 ||
            evidence==Guid.Empty || reason is not ("overflow" or "history_lost" or "unverifiable_history" or "restore_gap"))
            return false;
        await using var db=new NpgsqlConnection(connection);
        await db.OpenAsync(ct);
        await using var command=new NpgsqlCommand("SELECT control.quarantine_provider_event_gap(@iss,@id,@reason)",db);
        command.Parameters.AddWithValue("iss",NpgsqlDbType.Text,issuer);
        command.Parameters.AddWithValue("id",NpgsqlDbType.Uuid,evidence);
        command.Parameters.AddWithValue("reason",NpgsqlDbType.Text,reason);
        // No automatic retry of uncertain command results. The operator can
        // repeat the exact same evidence ID after independently reading state.
        return await command.ExecuteScalarAsync(ct) is true;
    }
}
