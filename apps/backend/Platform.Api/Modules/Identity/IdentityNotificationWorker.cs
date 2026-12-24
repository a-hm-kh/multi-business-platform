using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

internal enum NotificationWorkOutcome { Empty, Delivered, Pending }

// One bounded outbox operation. A scheduler may invoke this with a dedicated
// login. Failure leaves the existing lease for retry, never acknowledges early.
// A successful SMTP transfer is acceptance by the next mail server, not proof
// of delivery to a human. Duplicate transport delivery after a crash is possible.
internal sealed class IdentityNotificationWorker
{
    private readonly string connection;
    private readonly SecurityMailTransport mail;

    internal IdentityNotificationWorker(string configuration, SecurityMailTransport mail)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid notification database configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_notification_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated notification runtime required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connection = settings.ConnectionString;
        this.mail = mail;
    }

    internal async Task<NotificationWorkOutcome> RunOnceAsync(CancellationToken ct)
    {
        try
        {
            await using var db = new NpgsqlConnection(connection);
            await db.OpenAsync(ct);
            Guid auditId, lease;
            string email, kind;
            await using (var claim = new NpgsqlCommand("SELECT audit_id,email,kind,lease_id FROM control.claim_identity_security_notification()", db))
            await using (var row = await claim.ExecuteReaderAsync(ct))
            {
                if (!await row.ReadAsync(ct)) return NotificationWorkOutcome.Empty;
                auditId = row.GetGuid(0); email = row.GetString(1); kind = row.GetString(2); lease = row.GetGuid(3);
                if (await row.ReadAsync(ct)) throw new InvalidOperationException("Unexpected notification claim count.");
            }
            if (!await mail.SendNoticeAsync(email, kind, auditId, ct)) return NotificationWorkOutcome.Pending;
            await using var ack = new NpgsqlCommand("SELECT control.ack_identity_security_notification(@id,@lease)", db);
            ack.Parameters.AddWithValue("id", NpgsqlDbType.Uuid, auditId);
            ack.Parameters.AddWithValue("lease", NpgsqlDbType.Uuid, lease);
            return await ack.ExecuteScalarAsync(ct) is true ? NotificationWorkOutcome.Delivered : NotificationWorkOutcome.Pending;
        }
        catch (Exception ex) when (ex is NpgsqlException or TimeoutException or OperationCanceledException)
        { return NotificationWorkOutcome.Pending; }
    }
}
