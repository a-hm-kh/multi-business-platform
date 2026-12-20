using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Internal prerequisite only. Request and organization must be resolved from
// trusted server-side enrollment state, never an arbitrary client actor ID.
// Final provider provisioning evidence and operational routes remain pending.
internal sealed class VerifiedEnrollmentActivator
{
    private readonly string connectionString;
    private readonly ProviderTokenIntrospection provider;

    internal VerifiedEnrollmentActivator(string configuration, ProviderTokenIntrospection provider)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new NpgsqlConnectionStringBuilder(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid activation database configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_enrollment_activation_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated activation runtime identity required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connectionString = settings.ConnectionString;
        this.provider = provider ?? throw new ArgumentNullException(nameof(provider));
    }

    internal async Task<EnrollmentApprovalOutcome> ActivateAsync(HttpContext context, Guid requestId, Guid organizationId,
        CancellationToken cancellationToken)
    {
        if (requestId == Guid.Empty || organizationId == Guid.Empty)
            return EnrollmentApprovalOutcome.Denied;
        var (outcome, actor) = await EnrollmentActorGate.CheckAsync(context, provider, cancellationToken);
        if (actor is null) return outcome;

        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(
            System.Data.IsolationLevel.ReadCommitted, cancellationToken);
        await using var command = new NpgsqlCommand(
            "SELECT control.activate_customer_enrollment(@request,@org,@actorIssuer,@actorSubject,@sid)", connection, transaction);
        command.Parameters.AddWithValue("request", NpgsqlDbType.Uuid, requestId);
        command.Parameters.AddWithValue("org", NpgsqlDbType.Uuid, organizationId);
        command.Parameters.AddWithValue("actorIssuer", NpgsqlDbType.Text, actor.Issuer);
        command.Parameters.AddWithValue("actorSubject", NpgsqlDbType.Text, actor.Subject);
        command.Parameters.AddWithValue("sid", NpgsqlDbType.Text, actor.ProviderSessionId);
        var result = await command.ExecuteScalarAsync(cancellationToken);
        if (result is not bool accepted) throw new InvalidOperationException("Unexpected activation result.");
        await transaction.CommitAsync(cancellationToken);
        return accepted ? EnrollmentApprovalOutcome.Approved : EnrollmentApprovalOutcome.Denied;
    }
}
