using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Trusted server-side capability, not a token validator or HTTP endpoint.
// A separate credential may execute only apply_provider_logout_event.
internal sealed class ProviderLogoutReceiptWriter
{
    private readonly string connectionString;

    internal ProviderLogoutReceiptWriter(string configuration)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new NpgsqlConnectionStringBuilder(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid logout database configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_logout_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated logout runtime identity required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connectionString = settings.ConnectionString;
    }

    // One READ COMMITTED transaction, no acknowledgement before
    // successful commit. Database exceptions propagate; callers must not report
    // success on timeout or connection loss. Exact retry is safe.
    internal async Task<bool> ApplyAsync(VerifiedProviderLogout verified, CancellationToken cancellationToken)
    {
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(
            System.Data.IsolationLevel.ReadCommitted, cancellationToken);
        await using var command = new NpgsqlCommand(
            "SELECT control.apply_provider_logout_event(@issuer,@subject,@sid,@jti)", connection, transaction);
        command.Parameters.AddWithValue("issuer", NpgsqlDbType.Text, verified.Issuer);
        command.Parameters.AddWithValue("subject", NpgsqlDbType.Text, verified.Subject);
        command.Parameters.AddWithValue("sid", NpgsqlDbType.Text, verified.ProviderSessionId);
        command.Parameters.AddWithValue("jti", NpgsqlDbType.Text, verified.EventId);
        var result = await command.ExecuteScalarAsync(cancellationToken);
        if (result is not bool accepted)
            throw new InvalidOperationException("Unexpected logout receipt result.");
        await transaction.CommitAsync(cancellationToken);
        return accepted;
    }
}
