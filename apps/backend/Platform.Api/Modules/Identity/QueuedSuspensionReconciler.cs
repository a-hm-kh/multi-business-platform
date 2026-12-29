using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

internal enum SuspensionWorkOutcome { Empty, Pending, DisabledObserved }

// Automatic, no caller-selected target. Local suspension remains binding
// during failure and retry. A leased operation can only converge on disable.
internal sealed class QueuedSuspensionReconciler
{
    private readonly string connection;
    private readonly ProviderEnrollmentProvisioner provider;
    internal QueuedSuspensionReconciler(string configuration, ProviderEnrollmentProvisioner provider)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid queued suspension configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_queued_suspension_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated queued suspension runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connection = settings.ConnectionString;
        this.provider = provider;
    }

    internal async Task<SuspensionWorkOutcome> RunOnceAsync(CancellationToken ct)
    {
        try
        {
            await using var db = new NpgsqlConnection(connection);
            await db.OpenAsync(ct);
            Guid request, lease, org, nonce, subject, credential;
            await using (var claim = new NpgsqlCommand("SELECT * FROM control.claim_provider_suspension(@iss)", db))
            {
                claim.Parameters.AddWithValue("iss", NpgsqlDbType.Text, provider.Authority);
                await using var row = await claim.ExecuteReaderAsync(ct);
                if (!await row.ReadAsync(ct)) return SuspensionWorkOutcome.Empty;
                request = row.GetGuid(0); lease = row.GetGuid(1); org = row.GetGuid(2);
                nonce = row.GetGuid(3); subject = row.GetGuid(4); credential = row.GetGuid(5);
                if (await row.ReadAsync(ct)) throw new InvalidOperationException("Ambiguous suspension claim.");
            }
            var result = await provider.DisableSuspendedRecipientAsync(new(org, request, nonce), subject, credential, ct);
            if (result.State != ProviderProvisioningState.RecipientPasswordObserved ||
                result.Subject != subject.ToString("D") || result.CredentialId != credential)
                return SuspensionWorkOutcome.Pending;
            await using var observe = new NpgsqlCommand("SELECT control.observe_claimed_provider_suspension(@request,@lease,@iss,@org,@nonce,@subject,@credential)", db);
            observe.Parameters.AddWithValue("request", NpgsqlDbType.Uuid, request);
            observe.Parameters.AddWithValue("lease", NpgsqlDbType.Uuid, lease);
            observe.Parameters.AddWithValue("iss", NpgsqlDbType.Text, provider.Authority);
            observe.Parameters.AddWithValue("org", NpgsqlDbType.Uuid, org);
            observe.Parameters.AddWithValue("nonce", NpgsqlDbType.Uuid, nonce);
            observe.Parameters.AddWithValue("subject", NpgsqlDbType.Uuid, subject);
            observe.Parameters.AddWithValue("credential", NpgsqlDbType.Uuid, credential);
            return await observe.ExecuteScalarAsync(ct) is true ? SuspensionWorkOutcome.DisabledObserved : SuspensionWorkOutcome.Pending;
        }
        catch (Exception ex) when (ex is NpgsqlException or TimeoutException or OperationCanceledException)
        { return SuspensionWorkOutcome.Pending; }
    }
}
