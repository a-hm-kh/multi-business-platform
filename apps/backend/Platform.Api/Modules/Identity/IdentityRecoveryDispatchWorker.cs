using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

internal enum RecoveryWorkOutcome { NoClaim, Pending, Dispatched }

// A committed one-shot claim precedes the provider action. Unknown outcomes
// remain pending and require supervised reconciliation; never resend or mark
// recovery complete just because an email dispatch returned 204.
internal sealed class IdentityRecoveryDispatchWorker
{
    private readonly string connection;
    private readonly ProviderRecoveryDispatcher provider;

    internal IdentityRecoveryDispatchWorker(string configuration, ProviderRecoveryDispatcher provider)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid recovery dispatch configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_recovery_dispatch_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated recovery dispatch runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connection = settings.ConnectionString;
        this.provider = provider;
    }

    internal async Task<RecoveryWorkOutcome> RunOnceAsync(Guid id, CancellationToken ct)
    {
        if (id == Guid.Empty) return RecoveryWorkOutcome.NoClaim;
        try
        {
            await using var db = new NpgsqlConnection(connection);
            await db.OpenAsync(ct);
            RecoveryDispatchTarget target;
            await using (var claim = new NpgsqlCommand("SELECT issuer,subject,email,baseline_credential FROM control.claim_identity_recovery_dispatch(@id)", db))
            {
                claim.Parameters.AddWithValue("id", NpgsqlDbType.Uuid, id);
                await using var row = await claim.ExecuteReaderAsync(ct);
                if (!await row.ReadAsync(ct)) return RecoveryWorkOutcome.NoClaim;
                target = new(row.GetString(0), row.GetString(1), row.GetString(2), row.GetGuid(3));
                if (await row.ReadAsync(ct)) throw new InvalidOperationException("Unexpected recovery claim count.");
            }
            if (await provider.DispatchAsync(target, ct) != RecoveryDispatchOutcome.Accepted)
                return RecoveryWorkOutcome.Pending;
            await using var observe = new NpgsqlCommand("SELECT control.observe_identity_recovery_dispatch(@id,@iss,@sub)", db);
            observe.Parameters.AddWithValue("id", NpgsqlDbType.Uuid, id);
            observe.Parameters.AddWithValue("iss", NpgsqlDbType.Text, target.Issuer);
            observe.Parameters.AddWithValue("sub", NpgsqlDbType.Text, target.Subject);
            return await observe.ExecuteScalarAsync(ct) is true ? RecoveryWorkOutcome.Dispatched : RecoveryWorkOutcome.Pending;
        }
        catch (Exception ex) when (ex is NpgsqlException or TimeoutException or OperationCanceledException)
        { return RecoveryWorkOutcome.Pending; }
    }
}
