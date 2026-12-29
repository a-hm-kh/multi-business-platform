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
        settings.Timeout=10;
        settings.CommandTimeout=15;
        connection=settings.ConnectionString;
        this.provider=provider;
    }
    private async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
    {
        var db=new NpgsqlConnection(connection);
        try
        {
            await db.OpenAsync(ct);
            return db;
        }
        catch
        {
            await db.DisposeAsync();
            throw;
        }
    }

    // Three bounded connection attempts at most. Authentication failures,
    // cancellation and permanent configuration errors are not retried.
    // This is deliberately a connection-open helper, not a command retry.
    internal static async Task<T> RetryDatabaseOpenAsync<T>(
        Func<CancellationToken,Task<T>> open,CancellationToken ct,
        Func<TimeSpan,CancellationToken,Task>? delay=null)
    {
        for (var attempt=1;;attempt++)
        {
            ct.ThrowIfCancellationRequested();
            try { return await open(ct); }
            catch (Exception ex) when (attempt<3 && !ct.IsCancellationRequested &&
                (ex is TimeoutException || ex is NpgsqlException { IsTransient: true }))
            {
                var wait=TimeSpan.FromMilliseconds(attempt==1?250:1000);
                if (delay is null) await Task.Delay(wait,ct);
                else await delay(wait,ct);
            }
        }
    }

    private static string ClassifyFailure(Exception ex)
    {
        for (Exception? cause=ex;cause is not null;cause=cause.InnerException)
        {
            if (cause is PostgresException pg) return "sqlstate-"+pg.SqlState;
            if (cause is System.Net.Sockets.SocketException socket) return "socket-"+socket.SocketErrorCode;
            if (cause is TimeoutException) return "timeout";
            if (cause is System.Security.Authentication.AuthenticationException) return "authentication";
            if (cause is OperationCanceledException) return "cancelled";
        }
        return ex is NpgsqlException { IsTransient: true } ? "transient" : "unavailable";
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
            // Opening a connection has no receipt side effect. Only this
            // step may be retried; never replay a command with an uncertain
            // result within the same scan.
            await using var db=await RetryDatabaseOpenAsync(OpenAsync,ct);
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
            LastOutcome += "-" + ClassifyFailure(ex);
            return new(SecurityEventReadOutcome.Pending,accepted,read.Events.Count-accepted);
        }
    }
}
