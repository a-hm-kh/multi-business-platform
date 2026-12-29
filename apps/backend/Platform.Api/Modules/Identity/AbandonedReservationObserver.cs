using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

internal enum AbandonedReservationWorkOutcome { Empty, Pending, Observed }

// Pre-staging reservations only. Use existing read-only exact ownership
// inspection; neither missing nor disabled observation is terminal proof.
internal sealed class AbandonedReservationObserver
{
    private readonly string connection;
    private readonly ProviderEnrollmentProvisioner provider;
    internal AbandonedReservationObserver(string configuration, ProviderEnrollmentProvisioner provider)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid abandoned reservation configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_abandoned_reservation_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated abandoned reservation runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connection = settings.ConnectionString;
        this.provider = provider;
    }

    internal async Task<AbandonedReservationWorkOutcome> RunOnceAsync(CancellationToken ct)
    {
        try
        {
            await using var db = new NpgsqlConnection(connection);
            await db.OpenAsync(ct);
            Guid request, lease, org, nonce;
            Guid? expected;
            await using (var claim = new NpgsqlCommand("SELECT * FROM control.claim_abandoned_reservation(@iss)", db))
            {
                claim.Parameters.AddWithValue("iss", NpgsqlDbType.Text, provider.Authority);
                await using var row = await claim.ExecuteReaderAsync(ct);
                if (!await row.ReadAsync(ct)) return AbandonedReservationWorkOutcome.Empty;
                request = row.GetGuid(0); lease = row.GetGuid(1); org = row.GetGuid(2); nonce = row.GetGuid(3);
                expected = row.IsDBNull(4) ? null : row.GetGuid(4);
                if (await row.ReadAsync(ct)) throw new InvalidOperationException("Ambiguous abandoned reservation claim.");
            }
            var result = await provider.InspectDisabledAsync(new(org, request, nonce), ct);
            Guid? observed = null;
            string state;
            if (result.State == ProviderProvisioningState.Missing) state = "missing";
            else if (result.State == ProviderProvisioningState.Disabled &&
                Guid.TryParseExact(result.Subject, "D", out var subject) && subject != Guid.Empty &&
                (expected is null || expected == subject))
            { state = "disabled"; observed = subject; }
            else return AbandonedReservationWorkOutcome.Pending;

            await using var observe = new NpgsqlCommand("SELECT control.observe_abandoned_reservation(@request,@lease,@iss,@org,@nonce,@state,@subject)", db);
            observe.Parameters.AddWithValue("request", NpgsqlDbType.Uuid, request);
            observe.Parameters.AddWithValue("lease", NpgsqlDbType.Uuid, lease);
            observe.Parameters.AddWithValue("iss", NpgsqlDbType.Text, provider.Authority);
            observe.Parameters.AddWithValue("org", NpgsqlDbType.Uuid, org);
            observe.Parameters.AddWithValue("nonce", NpgsqlDbType.Uuid, nonce);
            observe.Parameters.AddWithValue("state", NpgsqlDbType.Text, state);
            observe.Parameters.AddWithValue("subject", NpgsqlDbType.Uuid, (object?)observed ?? DBNull.Value);
            return await observe.ExecuteScalarAsync(ct) is true ? AbandonedReservationWorkOutcome.Observed : AbandonedReservationWorkOutcome.Pending;
        }
        catch (Exception ex) when (ex is NpgsqlException or TimeoutException or OperationCanceledException)
        { return AbandonedReservationWorkOutcome.Pending; }
    }
}
