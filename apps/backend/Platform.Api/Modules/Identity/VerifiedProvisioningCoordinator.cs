using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

internal enum EnrollmentProvisioningOutcome { Denied, Unavailable, Conflict, Reserved, Bound }
internal sealed record EnrollmentProvisioningResult(EnrollmentProvisioningOutcome Outcome, Guid? Subject = null);
internal enum EnrollmentStagingOutcome { Denied, Unavailable, Conflict, Staged }
internal sealed record EnrollmentStagingResult(EnrollmentStagingOutcome Outcome, Guid? AccountId = null);
internal enum EnrollmentCancellationOutcome { Denied, Unavailable, Cancelled }
internal sealed record EnrollmentCancellationResult(EnrollmentCancellationOutcome Outcome,
    ProviderProvisioningState? Observation = null);

// Development-only orchestration. The request and organization come from a
// trusted server-side lookup. No client-supplied nonce or provider subject.
// Do not keep a DB transaction open across external network calls.
internal sealed class VerifiedProvisioningCoordinator
{
    private readonly string connectionString;
    private readonly ProviderTokenIntrospection actorProvider;
    private readonly ProviderEnrollmentProvisioner provisioner;

    internal VerifiedProvisioningCoordinator(string configuration, ProviderTokenIntrospection actorProvider,
        ProviderEnrollmentProvisioner provisioner)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new NpgsqlConnectionStringBuilder(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid provisioning database configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_reservation_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated reservation runtime identity required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connectionString = settings.ConnectionString;
        this.actorProvider = actorProvider ?? throw new ArgumentNullException(nameof(actorProvider));
        this.provisioner = provisioner ?? throw new ArgumentNullException(nameof(provisioner));
    }

    internal async Task<EnrollmentProvisioningResult> ProvisionAsync(HttpContext context, Guid requestId, Guid organizationId,
        CancellationToken cancellationToken)
    {
        var (outcome, reservation) = await ReserveAsync(context, requestId, organizationId, cancellationToken);
        if (reservation is null) return new(outcome);

        // Only a committed, server-generated reservation reaches the provider.
        var result = await provisioner.CreateDisabledAsync(reservation, cancellationToken);
        if (result.State != ProviderProvisioningState.Disabled)
            return new(result.State == ProviderProvisioningState.Conflict
                ? EnrollmentProvisioningOutcome.Conflict : EnrollmentProvisioningOutcome.Unavailable);
        if (!Guid.TryParseExact(result.Subject, "D", out var subject) || subject == Guid.Empty)
            return new(EnrollmentProvisioningOutcome.Unavailable);

        // Recheck freshness and provider state after the external write, then
        // SQL independently rechecks local grant/session/deadline. An orphaned
        // disabled provider account is retained for safe reconciliation, not deleted.
        var (gate, actor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
        if (actor is null) return new(Map(gate));
        if (actor.Issuer != provisioner.Authority) return new(EnrollmentProvisioningOutcome.Denied);
        var accepted = await ExecuteAsync(
            "SELECT control.bind_provider_enrollment(@request,@org,@issuer,@subject,@sid,@nonce,@providerSubject)",
            requestId, organizationId, actor, reservation.OwnershipNonce, subject, cancellationToken);
        if (accepted is not bool bound) throw new InvalidOperationException("Unexpected reservation binding result.");
        return bound ? new(EnrollmentProvisioningOutcome.Bound, subject) : new(EnrollmentProvisioningOutcome.Denied);
    }

    // The disabled target cannot authenticate. A verified scoped approver
    // stages its exact provider subject without issuing a credential or session.
    internal async Task<EnrollmentStagingResult> StageAsync(HttpContext context, Guid requestId, Guid organizationId,
        CancellationToken cancellationToken)
    {
        if (requestId == Guid.Empty || organizationId == Guid.Empty)
            return new(EnrollmentStagingOutcome.Denied);
        var (gate, actor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
        if (actor is null) return new(MapStage(gate));
        if (actor.Issuer != provisioner.Authority) return new(EnrollmentStagingOutcome.Denied);
        var result = await ExecuteAsync("SELECT control.resolve_provider_staging_nonce(@request,@org,@issuer,@subject,@sid)",
            requestId, organizationId, actor, null, null, cancellationToken);
        if (result is DBNull) return new(EnrollmentStagingOutcome.Denied);
        if (result is not Guid nonce || nonce == Guid.Empty)
            throw new InvalidOperationException("Unexpected provider staging lookup result.");

        var observation = await provisioner.InspectDisabledAsync(new(organizationId, requestId, nonce), cancellationToken);
        if (observation.State == ProviderProvisioningState.Unavailable)
            return new(EnrollmentStagingOutcome.Unavailable);
        if (observation.State != ProviderProvisioningState.Disabled ||
            !Guid.TryParseExact(observation.Subject, "D", out var subject) || subject == Guid.Empty)
            return new(EnrollmentStagingOutcome.Conflict);

        var (finalGate, finalActor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
        if (finalActor is null) return new(MapStage(finalGate));
        if (finalActor.Issuer != provisioner.Authority) return new(EnrollmentStagingOutcome.Denied);
        var staged = await ExecuteAsync(
            "SELECT control.stage_reserved_provider_enrollment(@request,@org,@issuer,@subject,@sid,@nonce,@providerSubject)",
            requestId, organizationId, finalActor, nonce, subject, cancellationToken);
        if (staged is DBNull) return new(EnrollmentStagingOutcome.Denied);
        if (staged is not Guid account || account == Guid.Empty)
            throw new InvalidOperationException("Unexpected provider staging result.");
        return new(EnrollmentStagingOutcome.Staged, account);
    }

    private static EnrollmentStagingOutcome MapStage(EnrollmentApprovalOutcome outcome) =>
        outcome == EnrollmentApprovalOutcome.ProviderUnavailable ? EnrollmentStagingOutcome.Unavailable
            : EnrollmentStagingOutcome.Denied;

    // Cancellation commits first. The external readback is a point-in-time
    // observation, not proof of cleanup or permanent absence. An outage must
    // not undo cancellation. Never issue a create/delete/update on this path.
    internal async Task<EnrollmentCancellationResult> CancelAsync(HttpContext context, Guid requestId, Guid organizationId,
        CancellationToken cancellationToken)
    {
        if (requestId == Guid.Empty || organizationId == Guid.Empty)
            return new(EnrollmentCancellationOutcome.Denied);
        var (gate, actor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
        if (actor is null) return new(gate == EnrollmentApprovalOutcome.ProviderUnavailable
            ? EnrollmentCancellationOutcome.Unavailable : EnrollmentCancellationOutcome.Denied);
        if (actor.Issuer != provisioner.Authority) return new(EnrollmentCancellationOutcome.Denied);
        var result = await ExecuteAsync("SELECT control.cancel_provider_enrollment(@request,@org,@issuer,@subject,@sid)",
            requestId, organizationId, actor, null, null, cancellationToken);
        if (result is DBNull) return new(EnrollmentCancellationOutcome.Denied);
        if (result is not Guid nonce || nonce == Guid.Empty)
            throw new InvalidOperationException("Unexpected enrollment cancellation result.");
        var observation = await provisioner.InspectDisabledAsync(new(organizationId, requestId, nonce), cancellationToken);
        return new(EnrollmentCancellationOutcome.Cancelled, observation.State);
    }

    // Separate committed reservation boundary; not an HTTP API. The returned
    // nonce is server-internal evidence, never sent to a client.
    internal async Task<(EnrollmentProvisioningOutcome Outcome, ProviderEnrollmentReservation? Reservation)> ReserveAsync(
        HttpContext context, Guid requestId, Guid organizationId, CancellationToken cancellationToken)
    {
        if (requestId == Guid.Empty || organizationId == Guid.Empty)
            return (EnrollmentProvisioningOutcome.Denied, null);
        var (gate, actor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
        if (actor is null) return (Map(gate), null);
        if (actor.Issuer != provisioner.Authority) return (EnrollmentProvisioningOutcome.Denied, null);
        var result = await ExecuteAsync("SELECT control.reserve_provider_enrollment(@request,@org,@issuer,@subject,@sid)",
            requestId, organizationId, actor, null, null, cancellationToken);
        if (result is DBNull) return (EnrollmentProvisioningOutcome.Denied, null);
        if (result is not Guid nonce || nonce == Guid.Empty)
            throw new InvalidOperationException("Unexpected enrollment reservation result.");
        return (EnrollmentProvisioningOutcome.Reserved, new(organizationId, requestId, nonce));
    }

    private static EnrollmentProvisioningOutcome Map(EnrollmentApprovalOutcome outcome) =>
        outcome == EnrollmentApprovalOutcome.ProviderUnavailable ? EnrollmentProvisioningOutcome.Unavailable
            : EnrollmentProvisioningOutcome.Denied;

    private async Task<object?> ExecuteAsync(string statement, Guid requestId, Guid organizationId,
        VerifiedExternalIdentity actor, Guid? nonce, Guid? providerSubject, CancellationToken cancellationToken)
    {
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(
            System.Data.IsolationLevel.ReadCommitted, cancellationToken);
        await using var command = new NpgsqlCommand(statement, connection, transaction);
        command.Parameters.AddWithValue("request", NpgsqlDbType.Uuid, requestId);
        command.Parameters.AddWithValue("org", NpgsqlDbType.Uuid, organizationId);
        command.Parameters.AddWithValue("issuer", NpgsqlDbType.Text, actor.Issuer);
        command.Parameters.AddWithValue("subject", NpgsqlDbType.Text, actor.Subject);
        command.Parameters.AddWithValue("sid", NpgsqlDbType.Text, actor.ProviderSessionId);
        if (nonce is Guid n && providerSubject is Guid s)
        {
            command.Parameters.AddWithValue("nonce", NpgsqlDbType.Uuid, n);
            command.Parameters.AddWithValue("providerSubject", NpgsqlDbType.Uuid, s);
        }
        var result = await command.ExecuteScalarAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return result;
    }
}
