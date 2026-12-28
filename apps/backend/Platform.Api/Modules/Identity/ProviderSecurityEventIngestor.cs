using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

internal sealed record SecurityEventIngestResult(SecurityEventReadOutcome Outcome, int Acknowledged, int Unresolved);

// One bounded read, explicit invocation only. A failed/unknown receipt is
// unresolved, not silently skipped. No completeness watermark is advanced.
internal sealed class ProviderSecurityEventIngestor
{
    private readonly string connection;
    private readonly ProviderSecurityEventReader provider;
    // Fixed classifications only, no SQL, identity, token or response bodies.
    internal string LastOutcome { get; private set; } = "not-started";
    internal ProviderSecurityEventIngestor(string configuration, ProviderSecurityEventReader provider)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid security event configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_security_event_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated security event runtime required.");
        settings.Enlist=false;
        settings.IncludeErrorDetail=false;
        settings.PersistSecurityInfo=false;
        settings.Timeout=5;
        settings.CommandTimeout=15;
        connection=settings.ConnectionString;
        this.provider=provider;
    }
    internal async Task<SecurityEventIngestResult> RunOnceAsync(CancellationToken ct)
    {
        LastOutcome="provider-read";
        var read=await provider.ReadAsync(ct);
        if (read.Outcome!=SecurityEventReadOutcome.Observed) { LastOutcome="provider-"+read.Outcome; return new(read.Outcome,0,0); }
        var accepted=0;
        var unresolved=0;
        try
        {
            LastOutcome="database-open";
            await using var db=new NpgsqlConnection(connection);
            await db.OpenAsync(ct);
            foreach (var item in read.Events)
            {
                ct.ThrowIfCancellationRequested();
                LastOutcome="receipt";
                await using var command=new NpgsqlCommand("SELECT control.receive_provider_security_event(@iss,@id,@sub,@kind,@time)",db);
                command.Parameters.AddWithValue("iss",NpgsqlDbType.Text,provider.Authority);
                command.Parameters.AddWithValue("id",NpgsqlDbType.Text,item.Id);
                command.Parameters.AddWithValue("sub",NpgsqlDbType.Text,item.Subject);
                command.Parameters.AddWithValue("kind",NpgsqlDbType.Text,item.Kind);
                command.Parameters.AddWithValue("time",NpgsqlDbType.TimestampTz,item.OccurredAt.ToUniversalTime());
                if (await command.ExecuteScalarAsync(ct) is true) accepted++;
                else unresolved++;
            }
            LastOutcome=unresolved==0?"observed":"receipt-rejected";
            return new(unresolved==0 ? SecurityEventReadOutcome.Observed : SecurityEventReadOutcome.Pending,accepted,unresolved);
        }
        catch (Exception ex) when (ex is NpgsqlException or TimeoutException or OperationCanceledException)
        {
            LastOutcome += ex is PostgresException pg ? "-sqlstate-"+pg.SqlState : "-unavailable";
            return new(SecurityEventReadOutcome.Pending,accepted,read.Events.Count-accepted);
        }
    }
}
