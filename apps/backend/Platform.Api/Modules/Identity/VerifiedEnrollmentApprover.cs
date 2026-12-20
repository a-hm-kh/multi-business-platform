using System.Security.Claims;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Internal prerequisite only. The caller must enforce privileged MFA,
// provider liveness and authorization before any operational endpoint exists.
internal sealed class VerifiedEnrollmentApprover
{
    private readonly string connectionString;

    internal VerifiedEnrollmentApprover(string configuration)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new NpgsqlConnectionStringBuilder(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid approval database configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_enrollment_approval_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated approval runtime identity required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connectionString = settings.ConnectionString;
    }

    internal async Task<bool> ApproveAsync(ClaimsPrincipal principal, ApprovedEnrollmentTarget target,
        CancellationToken cancellationToken)
    {
        var actor = CustomerBearerAuthentication.GetVerifiedIdentity(principal);
        if (actor is null || target.RequestId == Guid.Empty || target.OrganizationId == Guid.Empty)
            return false;
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(
            System.Data.IsolationLevel.ReadCommitted, cancellationToken);
        await using var command = new NpgsqlCommand(
            "SELECT control.approve_customer_enrollment(@request,@org,@actorIssuer,@actorSubject,@sid,@issuer,@subject)", connection, transaction);
        command.Parameters.AddWithValue("request", NpgsqlDbType.Uuid, target.RequestId);
        command.Parameters.AddWithValue("org", NpgsqlDbType.Uuid, target.OrganizationId);
        command.Parameters.AddWithValue("actorIssuer", NpgsqlDbType.Text, actor.Issuer);
        command.Parameters.AddWithValue("actorSubject", NpgsqlDbType.Text, actor.Subject);
        command.Parameters.AddWithValue("sid", NpgsqlDbType.Text, actor.ProviderSessionId);
        command.Parameters.AddWithValue("issuer", NpgsqlDbType.Text, target.Issuer);
        command.Parameters.AddWithValue("subject", NpgsqlDbType.Text, target.Subject);
        var result = await command.ExecuteScalarAsync(cancellationToken);
        if (result is not bool accepted) throw new InvalidOperationException("Unexpected approval result.");
        await transaction.CommitAsync(cancellationToken);
        return accepted;
    }
}
