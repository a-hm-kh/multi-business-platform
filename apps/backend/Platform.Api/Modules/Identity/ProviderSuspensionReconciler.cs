using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

// Internal worker prerequisite; never exposed as a caller-controlled route.
// A readback of disabled state is not proof of provider session invalidation.
internal sealed class ProviderSuspensionReconciler
{
    private readonly string connectionString;
    private readonly ProviderEnrollmentProvisioner provider;

    internal ProviderSuspensionReconciler(string configuration, ProviderEnrollmentProvisioner provider)
    {
        var settings = new NpgsqlConnectionStringBuilder(configuration);
        if (settings.Database != "platform_control" || settings.Username != "platform_suspension_reconciliation_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated suspension reconciliation runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connectionString = settings.ConnectionString;
        this.provider = provider;
    }

    internal async Task<CredentialSetupOutcome> ReconcileAsync(Guid request, CancellationToken ct)
    {
        if (request == Guid.Empty) return CredentialSetupOutcome.Denied;
        try
        {
            Guid org, nonce, subject, credential;
            await using (var connection = new NpgsqlConnection(connectionString))
            {
                await connection.OpenAsync(ct);
                await using var tx = await connection.BeginTransactionAsync(System.Data.IsolationLevel.ReadCommitted, ct);
                await using (var command = new NpgsqlCommand("SELECT * FROM control.resolve_pending_provider_suspension(@request)", connection, tx))
                {
                    command.Parameters.AddWithValue("request", NpgsqlDbType.Uuid, request);
                    await using var reader = await command.ExecuteReaderAsync(ct);
                    if (!await reader.ReadAsync(ct)) return CredentialSetupOutcome.Denied;
                    org = reader.GetGuid(0); nonce = reader.GetGuid(1); subject = reader.GetGuid(2); credential = reader.GetGuid(3);
                    if (await reader.ReadAsync(ct)) throw new InvalidOperationException("Ambiguous suspension intent.");
                }
                await tx.CommitAsync(ct);
            }

            var result = await provider.DisableSuspendedRecipientAsync(new(org, request, nonce), subject, credential, ct);
            if (result.State == ProviderProvisioningState.Unavailable) return CredentialSetupOutcome.Unavailable;
            if (result.State != ProviderProvisioningState.RecipientPasswordObserved ||
                result.Subject != subject.ToString("D") || result.CredentialId != credential)
                return CredentialSetupOutcome.Conflict;

            await using var writer = new NpgsqlConnection(connectionString);
            await writer.OpenAsync(ct);
            await using var transaction = await writer.BeginTransactionAsync(System.Data.IsolationLevel.ReadCommitted, ct);
            await using var observe = new NpgsqlCommand("SELECT control.observe_provider_suspension(@request,@org,@nonce,@subject,@credential)", writer, transaction);
            observe.Parameters.AddWithValue("request", NpgsqlDbType.Uuid, request);
            observe.Parameters.AddWithValue("org", NpgsqlDbType.Uuid, org);
            observe.Parameters.AddWithValue("nonce", NpgsqlDbType.Uuid, nonce);
            observe.Parameters.AddWithValue("subject", NpgsqlDbType.Uuid, subject);
            observe.Parameters.AddWithValue("credential", NpgsqlDbType.Uuid, credential);
            var observed = await observe.ExecuteScalarAsync(ct);
            await transaction.CommitAsync(ct);
            return observed is true ? CredentialSetupOutcome.Claimed : CredentialSetupOutcome.Denied;
        }
        catch (NpgsqlException) { return CredentialSetupOutcome.Unavailable; }
        catch (TimeoutException) { return CredentialSetupOutcome.Unavailable; }
    }
}
