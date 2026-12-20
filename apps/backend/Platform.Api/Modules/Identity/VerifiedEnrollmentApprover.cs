using System.Net.Http.Headers;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

internal enum EnrollmentApprovalOutcome { Denied, ProviderUnavailable, Approved }

// Internal prerequisite only. Require signed recent MFA evidence and live
// provider state; final operational authorization and recovery remain pending.
internal sealed class VerifiedEnrollmentApprover
{
    private readonly string connectionString;
    private readonly ProviderTokenIntrospection provider;

    internal VerifiedEnrollmentApprover(string configuration, ProviderTokenIntrospection provider)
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
        this.provider = provider ?? throw new ArgumentNullException(nameof(provider));
    }

    // Call only from the same authenticated request; the bearer header is the
    // token that produced the normalized principal, not a second caller input.
    internal async Task<EnrollmentApprovalOutcome> ApproveAsync(HttpContext context, ApprovedEnrollmentTarget target,
        CancellationToken cancellationToken)
    {
        var actor = CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
        if (actor is null || !CustomerBearerAuthentication.HasEnrollmentMfa(context.User, DateTimeOffset.UtcNow) ||
            target.RequestId == Guid.Empty || target.OrganizationId == Guid.Empty ||
            !AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(), out var header) ||
            !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrEmpty(header.Parameter))
            return EnrollmentApprovalOutcome.Denied;
        var state = await provider.CheckAsync(header.Parameter, actor, cancellationToken);
        if (state != ProviderTokenState.Active)
            return state == ProviderTokenState.Inactive ? EnrollmentApprovalOutcome.Denied
                : EnrollmentApprovalOutcome.ProviderUnavailable;

        // Local eligibility is rechecked in the database transaction; external
        // logout after introspection is not an atomic distributed transaction.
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
        return accepted ? EnrollmentApprovalOutcome.Approved : EnrollmentApprovalOutcome.Denied;
    }
}
