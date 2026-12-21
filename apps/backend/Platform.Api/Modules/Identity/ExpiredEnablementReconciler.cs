using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

internal enum ExpiredEnablementWorkOutcome { Empty, Pending, DisabledObserved }

// Committed claim identifies the expired, never-activated provider account.
// No caller-selected request, account, credential or organization. Repeat
// readback after a delay because an earlier enable request may arrive late.
internal sealed class ExpiredEnablementReconciler
{
    private readonly string connection;
    private readonly ProviderEnrollmentProvisioner provider;
    internal ExpiredEnablementReconciler(string configuration, ProviderEnrollmentProvisioner provider)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid expired enrollment configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_expired_enablement_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated expired enrollment runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connection = settings.ConnectionString;
        this.provider = provider;
    }

    internal async Task<ExpiredEnablementWorkOutcome> RunOnceAsync(CancellationToken ct)
    {
        try
        {
            await using var db = new NpgsqlConnection(connection);
            await db.OpenAsync(ct);
            Guid request, lease, org, nonce, subject, credential;
            await using (var claim = new NpgsqlCommand("SELECT * FROM control.claim_expired_enablement(@iss)", db))
            {
                claim.Parameters.AddWithValue("iss", NpgsqlDbType.Text, provider.Authority);
                await using var row = await claim.ExecuteReaderAsync(ct);
                if (!await row.ReadAsync(ct)) return ExpiredEnablementWorkOutcome.Empty;
                request = row.GetGuid(0); lease = row.GetGuid(1); org = row.GetGuid(2);
                nonce = row.GetGuid(3); subject = row.GetGuid(4); credential = row.GetGuid(5);
                if (await row.ReadAsync(ct)) throw new InvalidOperationException("Ambiguous expired enrollment claim.");
            }
            // Existing exact ownership and credential readback, disable-only.
            var result = await provider.DisableSuspendedRecipientAsync(new(org, request, nonce), subject, credential, ct);
            if (result.State != ProviderProvisioningState.RecipientPasswordObserved ||
                result.Subject != subject.ToString("D") || result.CredentialId != credential)
                return ExpiredEnablementWorkOutcome.Pending;
            await using var observe = new NpgsqlCommand("SELECT control.observe_expired_enablement_disabled(@request,@lease,@iss,@org,@nonce,@subject,@credential)", db);
            observe.Parameters.AddWithValue("request", NpgsqlDbType.Uuid, request);
            observe.Parameters.AddWithValue("lease", NpgsqlDbType.Uuid, lease);
            observe.Parameters.AddWithValue("iss", NpgsqlDbType.Text, provider.Authority);
            observe.Parameters.AddWithValue("org", NpgsqlDbType.Uuid, org);
            observe.Parameters.AddWithValue("nonce", NpgsqlDbType.Uuid, nonce);
            observe.Parameters.AddWithValue("subject", NpgsqlDbType.Uuid, subject);
            observe.Parameters.AddWithValue("credential", NpgsqlDbType.Uuid, credential);
            return await observe.ExecuteScalarAsync(ct) is true ? ExpiredEnablementWorkOutcome.DisabledObserved : ExpiredEnablementWorkOutcome.Pending;
        }
        catch (Exception ex) when (ex is NpgsqlException or TimeoutException or OperationCanceledException)
        { return ExpiredEnablementWorkOutcome.Pending; }
    }
}
