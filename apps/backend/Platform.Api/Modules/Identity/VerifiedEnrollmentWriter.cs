using System.Security.Claims;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Must be constructed by a trusted server-side approval/target lookup,
// never deserialized from a client request. Not an invitation credential.
internal sealed record ApprovedEnrollmentTarget(Guid RequestId, Guid OrganizationId, string Issuer, string Subject);

// Inactive staging only. No public registration, activation or approval
// authority. The future caller must authorize the actor and bind this target.
internal sealed class VerifiedEnrollmentWriter
{
    private readonly string connectionString;

    internal VerifiedEnrollmentWriter(string configuration)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new NpgsqlConnectionStringBuilder(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid enrollment database configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_enrollment_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated enrollment runtime identity required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connectionString = settings.ConnectionString;
    }

    internal async Task<Guid?> StageAsync(ClaimsPrincipal principal, ApprovedEnrollmentTarget target,
        CancellationToken cancellationToken)
    {
        var identity = CustomerBearerAuthentication.GetVerifiedIdentity(principal);
        if (identity is null || target.RequestId == Guid.Empty || target.OrganizationId == Guid.Empty ||
            !string.Equals(identity.Issuer, target.Issuer, StringComparison.Ordinal) ||
            !string.Equals(identity.Subject, target.Subject, StringComparison.Ordinal))
            return null;

        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(
            System.Data.IsolationLevel.ReadCommitted, cancellationToken);
        await using var command = new NpgsqlCommand(
            "SELECT control.stage_customer_enrollment(@request,@org,@issuer,@subject)", connection, transaction);
        command.Parameters.AddWithValue("request", NpgsqlDbType.Uuid, target.RequestId);
        command.Parameters.AddWithValue("org", NpgsqlDbType.Uuid, target.OrganizationId);
        command.Parameters.AddWithValue("issuer", NpgsqlDbType.Text, identity.Issuer);
        command.Parameters.AddWithValue("subject", NpgsqlDbType.Text, identity.Subject);
        var result = await command.ExecuteScalarAsync(cancellationToken);
        if (result is not Guid && result is not DBNull)
            throw new InvalidOperationException("Unexpected enrollment staging result.");
        await transaction.CommitAsync(cancellationToken);
        return result is Guid account ? account : null;
    }
}
