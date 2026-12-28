using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

// Separate incident credential. Observation success never clears a gap.
// In guarded mode any uncertain batch is a denial, not silent continuation.
internal sealed class ProviderEventGuard
{
    private readonly string connection;
    private readonly string issuer;
    internal ProviderEventGuard(string configuration,string authority)
    {
        var settings=new NpgsqlConnectionStringBuilder(configuration);
        if(settings.Database!="platform_control" || settings.Username!="platform_security_gap_runtime" ||
           string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password) ||
           !Uri.TryCreate(authority,UriKind.Absolute,out var uri) || uri.Scheme!="http" || uri.Host!="127.0.0.1" ||
           uri.AbsolutePath is not ("/realms/business" or "/realms/platform-admin") ||
           uri.UserInfo.Length!=0 || uri.Query.Length!=0 || uri.Fragment.Length!=0 || authority.EndsWith('/'))
            throw new InvalidOperationException("Dedicated event guard configuration required.");
        settings.Enlist=false;settings.IncludeErrorDetail=false;settings.PersistSecurityInfo=false;
        settings.Timeout=10;settings.CommandTimeout=30;connection=settings.ConnectionString;issuer=authority;
    }
    internal async Task<SecurityEventIngestResult> ObserveAsync(
        Func<CancellationToken,Task<SecurityEventIngestResult>> read,CancellationToken ct)
    {
        var result=await read(ct);
        if(result.Outcome==SecurityEventReadOutcome.Observed && result.Unresolved==0) return result;
        ct.ThrowIfCancellationRequested();
        await using var db=new NpgsqlConnection(connection);
        await db.OpenAsync(ct);
        await using var command=new NpgsqlCommand("SELECT control.ensure_provider_event_gap(@iss,@reason)",db);
        command.Parameters.AddWithValue("iss",NpgsqlDbType.Text,issuer);
        command.Parameters.AddWithValue("reason",NpgsqlDbType.Text,result.Outcome==SecurityEventReadOutcome.Overflow?"overflow":"unverifiable_history");
        if(await command.ExecuteScalarAsync(ct) is not true)
            throw new InvalidOperationException("Unable to record provider gap; protected operation must remain disabled.");
        return result;
    }
}
