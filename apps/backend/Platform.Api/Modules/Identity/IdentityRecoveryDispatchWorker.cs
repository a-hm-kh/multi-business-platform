using System.Security.Cryptography;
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

    internal Task<RecoveryWorkOutcome> RunOnceAsync(Guid id, CancellationToken ct) =>
        id == Guid.Empty ? Task.FromResult(RecoveryWorkOutcome.NoClaim) : RunCoreAsync(id, ct);

    internal Task<RecoveryWorkOutcome> RunNextAsync(CancellationToken ct) => RunCoreAsync(null, ct);

    private async Task<RecoveryWorkOutcome> RunCoreAsync(Guid? requestedId, CancellationToken ct)
    {
        try
        {
            await using var db = new NpgsqlConnection(connection);
            await db.OpenAsync(ct);
            if(!requestedId.HasValue)
            {
                await using var reconcile=new NpgsqlCommand("SELECT control.reconcile_provider_recovery_delivery(@iss)",db);
                reconcile.Parameters.AddWithValue("iss",NpgsqlDbType.Text,provider.Authority);
                if(await reconcile.ExecuteScalarAsync(ct) is true) return RecoveryWorkOutcome.Dispatched;
            }
            RecoveryDispatchTarget target;
            Guid id;
            await using (var claim = new NpgsqlCommand(requestedId.HasValue
                ? "SELECT @id,issuer,subject,email,baseline_credential FROM control.claim_identity_recovery_dispatch(@id)"
                : "SELECT recovery_id,issuer,subject,email,baseline_credential FROM control.claim_next_identity_recovery_dispatch(@iss)", db))
            {
                if (requestedId.HasValue) claim.Parameters.AddWithValue("id", NpgsqlDbType.Uuid, requestedId.Value);
                else claim.Parameters.AddWithValue("iss", NpgsqlDbType.Text, provider.Authority);
                await using var row = await claim.ExecuteReaderAsync(ct);
                if (!await row.ReadAsync(ct)) return RecoveryWorkOutcome.NoClaim;
                id = row.GetGuid(0);
                target = new(row.GetString(1), row.GetString(2), row.GetString(3), row.GetGuid(4));
                if (await row.ReadAsync(ct)) throw new InvalidOperationException("Unexpected recovery claim count.");
            }
            if(target.Issuer!=provider.Authority) return RecoveryWorkOutcome.Pending;
            var permit=RandomNumberGenerator.GetBytes(32);
            var digest=SHA256.HashData(permit);
            try
            {
                await using var issue=new NpgsqlCommand("SELECT control.issue_provider_recovery_delivery(@id,@iss,@digest)",db);
                issue.Parameters.AddWithValue("id",NpgsqlDbType.Uuid,id);
                issue.Parameters.AddWithValue("iss",NpgsqlDbType.Text,target.Issuer);
                issue.Parameters.AddWithValue("digest",NpgsqlDbType.Bytea,digest);
                if(await issue.ExecuteScalarAsync(ct) is not true) return RecoveryWorkOutcome.Pending;
                if(await provider.DispatchAsync(target,id,permit,ct)!=RecoveryDispatchOutcome.Accepted)
                    return RecoveryWorkOutcome.Pending;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(permit);
                CryptographicOperations.ZeroMemory(digest);
            }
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
