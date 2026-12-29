using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

internal enum AdministratorRevocationWorkOutcome { Empty, Pending, Observed }
internal sealed record AdministratorRevocationTarget(string Issuer, string Subject, string SessionId);

// No caller-supplied identity selector. A committed DB lease identifies the
// exact revoked session. Absence and signed provider receipts are distinct.
internal sealed class AdministratorRevocationWorker
{
    private readonly string connection;
    private readonly AdministratorProviderSessionTerminator provider;
    internal string LastOutcome { get; private set; } = "not-started";
    internal AdministratorRevocationWorker(string configuration, AdministratorProviderSessionTerminator provider)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid reconciliation configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_admin_reconciliation_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated administrator reconciliation runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connection = settings.ConnectionString;
        this.provider = provider;
    }

    internal async Task<AdministratorRevocationWorkOutcome> RunOnceAsync(CancellationToken ct)
    {
        LastOutcome = "claim";
        try
        {
            await using var db = new NpgsqlConnection(connection);
            await db.OpenAsync(ct);
            Guid session, lease;
            AdministratorRevocationTarget target;
            await using (var claim = new NpgsqlCommand("SELECT * FROM control.claim_administrator_revocation(@iss)", db))
            {
                claim.Parameters.AddWithValue("iss", NpgsqlDbType.Text, provider.Authority);
                await using var row = await claim.ExecuteReaderAsync(ct);
                if (!await row.ReadAsync(ct)) return AdministratorRevocationWorkOutcome.Empty;
                session = row.GetGuid(0); lease = row.GetGuid(1);
                target = new(row.GetString(2), row.GetString(3), row.GetString(4));
                if (await row.ReadAsync(ct)) throw new InvalidOperationException("Ambiguous revocation claim.");
            }
            LastOutcome = "provider";
            if (!await provider.TerminateAsync(target, ct))
            {
                LastOutcome = provider.LastOutcome;
                return AdministratorRevocationWorkOutcome.Pending;
            }
            LastOutcome = "observe";
            await using var observe = new NpgsqlCommand("SELECT control.observe_administrator_provider_absence(@session,@lease,@iss,@sub,@sid)", db);
            observe.Parameters.AddWithValue("session", NpgsqlDbType.Uuid, session);
            observe.Parameters.AddWithValue("lease", NpgsqlDbType.Uuid, lease);
            observe.Parameters.AddWithValue("iss", NpgsqlDbType.Text, target.Issuer);
            observe.Parameters.AddWithValue("sub", NpgsqlDbType.Text, target.Subject);
            observe.Parameters.AddWithValue("sid", NpgsqlDbType.Text, target.SessionId);
            return await observe.ExecuteScalarAsync(ct) is true ? AdministratorRevocationWorkOutcome.Observed : AdministratorRevocationWorkOutcome.Pending;
        }
        catch (Exception ex) when (ex is NpgsqlException or TimeoutException or OperationCanceledException)
        {
            // SQLSTATE is a standard five-character error classification, not
            // the database error text or command parameters.
            if (ex is PostgresException pg) LastOutcome += "-sqlstate-" + pg.SqlState;
            else LastOutcome += "-unavailable";
            return AdministratorRevocationWorkOutcome.Pending;
        }
    }
}
