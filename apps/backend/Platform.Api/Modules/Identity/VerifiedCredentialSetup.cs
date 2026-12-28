using System.Security.Cryptography;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

internal enum CredentialSetupOutcome { Denied, Unavailable, Conflict, Issued, Claimed, PasswordObserved }

// Secret is owned by the trusted caller and cleared on Dispose. Never serialize
// or log this object, or return it through an HTTP response in this increment.
internal sealed class CredentialSetupTicket : IDisposable
{
    private readonly byte[] secret;
    internal CredentialSetupTicket(byte[] secret) => this.secret = secret;
    internal ReadOnlySpan<byte> Bytes => secret;
    public void Dispose() => CryptographicOperations.ZeroMemory(secret);
    public override string ToString() => "[REDACTED]";
}

internal sealed record CredentialSetupResult(CredentialSetupOutcome Outcome, CredentialSetupTicket? Ticket = null);

// Development-only authorization to a future credential setup operation.
// Initial password write is disposable development-only. No recipient delivery,
// target login or activation.
internal sealed class VerifiedCredentialSetup
{
    private readonly string connectionString;
    private readonly ProviderTokenIntrospection actorProvider;
    private readonly ProviderEnrollmentProvisioner provisioner;

    internal VerifiedCredentialSetup(string configuration, ProviderTokenIntrospection actorProvider,
        ProviderEnrollmentProvisioner provisioner)
    {
        NpgsqlConnectionStringBuilder settings;
        try { settings = new NpgsqlConnectionStringBuilder(configuration); }
        catch (ArgumentException) { throw new InvalidOperationException("Invalid credential setup database configuration."); }
        if (settings.Database != "platform_control" || settings.Username != "platform_credential_setup_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated credential setup runtime identity required.");
        settings.Enlist = false;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        settings.Timeout = 5;
        settings.CommandTimeout = 15;
        connectionString = settings.ConnectionString;
        this.actorProvider = actorProvider ?? throw new ArgumentNullException(nameof(actorProvider));
        this.provisioner = provisioner ?? throw new ArgumentNullException(nameof(provisioner));
    }

    internal async Task<CredentialSetupResult> IssueAsync(HttpContext context, Guid request, Guid organization,
        CancellationToken cancellationToken)
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        var transfer = false;
        try
        {
            var outcome = await ExecuteAsync(context, request, organization, SHA256.HashData(secret), true, cancellationToken);
            if (outcome != CredentialSetupOutcome.Issued) return new(outcome);
            var ticket = new CredentialSetupTicket(secret);
            transfer = true;
            return new(outcome, ticket);
        }
        finally { if (!transfer) CryptographicOperations.ZeroMemory(secret); }
    }

    internal Task<CredentialSetupOutcome> ClaimAsync(HttpContext context, Guid request, Guid organization,
        CredentialSetupTicket ticket, CancellationToken cancellationToken) =>
        ExecuteAsync(context, request, organization, SHA256.HashData(ticket.Bytes), false, cancellationToken);

    // A prior successful claim is necessary but insufficient: recheck the
    // exact current session, MFA, inactive local target and provider account.
    // Once dispatch intent commits, never retry the external password write.
    // The test password is deliberately discarded; it is not delivered.
    internal async Task<CredentialSetupOutcome> WriteInitialPasswordAsync(HttpContext context, Guid request,
        Guid organization, CredentialSetupTicket ticket, CancellationToken cancellationToken)
    {
        if (request == Guid.Empty || organization == Guid.Empty) return CredentialSetupOutcome.Denied;
        var digest = SHA256.HashData(ticket.Bytes);
        byte[]? secret = null;
        try
        {
            var (gate, actor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (actor is null) return Map(gate);
            if (actor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var lookup = await QueryAsync("SELECT control.resolve_credential_setup_nonce(@request,@org,@issuer,@subject,@sid)",
                request, organization, actor, null, null, null, cancellationToken);
            if (lookup is DBNull) return CredentialSetupOutcome.Denied;
            if (lookup is not Guid nonce || nonce == Guid.Empty)
                throw new InvalidOperationException("Unexpected credential write lookup result.");
            var reservation = new ProviderEnrollmentReservation(organization, request, nonce);
            var before = await provisioner.InspectDisabledAsync(reservation, cancellationToken);
            if (before.State == ProviderProvisioningState.Unavailable) return CredentialSetupOutcome.Unavailable;
            if (before.State != ProviderProvisioningState.Disabled ||
                !Guid.TryParseExact(before.Subject, "D", out var subject) || subject == Guid.Empty)
                return CredentialSetupOutcome.Conflict;
            var (writeGate, writeActor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (writeActor is null) return Map(writeGate);
            if (writeActor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var started = await QueryAsync(
                "SELECT control.begin_initial_credential_write(@request,@org,@issuer,@subject,@sid,@nonce,@providerSubject,@digest)",
                request, organization, writeActor, nonce, subject, digest, cancellationToken);
            if (started is not bool accepted) throw new InvalidOperationException("Unexpected credential dispatch result.");
            if (!accepted) return CredentialSetupOutcome.Denied;
            secret = RandomNumberGenerator.GetBytes(32);
            var observed = await provisioner.SetInitialPasswordAsync(reservation, subject, secret, cancellationToken);
            if (observed.State == ProviderProvisioningState.Unavailable) return CredentialSetupOutcome.Unavailable;
            if (observed.State != ProviderProvisioningState.InitialPasswordObserved ||
                observed.CredentialId is not Guid credential || credential == Guid.Empty)
                return CredentialSetupOutcome.Conflict;
            var (finalGate, finalActor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (finalActor is null) return Map(finalGate);
            if (finalActor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var completed = await QueryAsync(
                "SELECT control.observe_initial_credential_write(@request,@org,@issuer,@subject,@sid,@nonce,@providerSubject,@digest,@credential)",
                request, organization, finalActor, nonce, subject, digest, cancellationToken, credential);
            if (completed is not bool recorded) throw new InvalidOperationException("Unexpected credential observation result.");
            return recorded ? CredentialSetupOutcome.PasswordObserved : CredentialSetupOutcome.Denied;
        }
        catch (NpgsqlException) { return CredentialSetupOutcome.Unavailable; }
        catch (TimeoutException) { return CredentialSetupOutcome.Unavailable; }
        finally
        {
            CryptographicOperations.ZeroMemory(digest);
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
        }
    }

    // Internal supervised handoff prerequisite. The future caller must
    // verify the recipient independently; possession alone proves no identity.
    // Do not expose these methods as an unauthenticated redemption route.
    internal async Task<CredentialSetupResult> IssueHandoffAsync(HttpContext context, Guid request,
        Guid organization, CancellationToken cancellationToken)
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        var transfer = false;
        try
        {
            var outcome = await ExecuteHandoffAsync(context, request, organization, SHA256.HashData(secret),
                true, cancellationToken);
            if (outcome != CredentialSetupOutcome.Issued) return new(outcome);
            var ticket = new CredentialSetupTicket(secret);
            transfer = true;
            return new(outcome, ticket);
        }
        finally { if (!transfer) CryptographicOperations.ZeroMemory(secret); }
    }

    internal Task<CredentialSetupOutcome> ConfirmHandoffAsync(HttpContext context, Guid request, Guid organization,
        CredentialSetupTicket returnedChallenge, CancellationToken cancellationToken) =>
        ExecuteHandoffAsync(context, request, organization, SHA256.HashData(returnedChallenge.Bytes),
            false, cancellationToken);

    // Independent second-person attestation is not a recipient login or
    // proof of identity. The verifier must independently check the recipient.
    internal async Task<CredentialSetupOutcome> AttestHandoffAsync(HttpContext context, Guid request,
        Guid organization, CancellationToken cancellationToken)
    {
        try
        {
            if (request == Guid.Empty || organization == Guid.Empty) return CredentialSetupOutcome.Denied;
            var (gate, actor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (actor is null) return Map(gate);
            if (actor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var lookup = await QueryAsync("SELECT control.resolve_independent_handoff_nonce(@request,@org,@issuer,@subject,@sid)",
                request, organization, actor, null, null, null, cancellationToken);
            if (lookup is DBNull) return CredentialSetupOutcome.Denied;
            if (lookup is not Guid nonce || nonce == Guid.Empty)
                throw new InvalidOperationException("Unexpected independent handoff lookup result.");
            var observation = await provisioner.InspectInitialPasswordAsync(new(organization, request, nonce), cancellationToken);
            if (observation.State == ProviderProvisioningState.Unavailable) return CredentialSetupOutcome.Unavailable;
            if (observation.State != ProviderProvisioningState.InitialPasswordObserved ||
                !Guid.TryParseExact(observation.Subject, "D", out var subject) || subject == Guid.Empty ||
                observation.CredentialId is not Guid credential || credential == Guid.Empty)
                return CredentialSetupOutcome.Conflict;
            var (finalGate, finalActor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (finalActor is null) return Map(finalGate);
            if (finalActor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var result = await QueryAsync(
                "SELECT control.attest_independent_handoff(@request,@org,@issuer,@subject,@sid,@nonce,@providerSubject,@credential)",
                request, organization, finalActor, nonce, subject, null, cancellationToken, credential);
            if (result is not bool accepted) throw new InvalidOperationException("Unexpected independent handoff result.");
            return accepted ? CredentialSetupOutcome.Claimed : CredentialSetupOutcome.Denied;
        }
        catch (NpgsqlException) { return CredentialSetupOutcome.Unavailable; }
        catch (TimeoutException) { return CredentialSetupOutcome.Unavailable; }
    }

    // Disposable supervised setup: the simulated recipient supplies its own
    // high-entropy secret. No delivery, recipient authentication or activation.
    internal async Task<CredentialSetupOutcome> SetRecipientPasswordAsync(HttpContext context, Guid request,
        Guid organization, CredentialSetupTicket recipientSecret, CancellationToken cancellationToken)
    {
        if (request == Guid.Empty || organization == Guid.Empty || recipientSecret.Bytes.Length != 32)
            return CredentialSetupOutcome.Denied;
        byte[]? secret = null;
        try
        {
            var (gate, actor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (actor is null) return Map(gate);
            if (actor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var lookup = await QueryAsync("SELECT control.resolve_recipient_password_nonce(@request,@org,@issuer,@subject,@sid)",
                request, organization, actor, null, null, null, cancellationToken);
            if (lookup is DBNull) return CredentialSetupOutcome.Denied;
            if (lookup is not Guid nonce || nonce == Guid.Empty)
                throw new InvalidOperationException("Unexpected recipient setup lookup result.");
            var reservation = new ProviderEnrollmentReservation(organization, request, nonce);
            var before = await provisioner.InspectInitialPasswordAsync(reservation, cancellationToken);
            if (before.State == ProviderProvisioningState.Unavailable) return CredentialSetupOutcome.Unavailable;
            if (before.State != ProviderProvisioningState.InitialPasswordObserved ||
                !Guid.TryParseExact(before.Subject, "D", out var subject) || subject == Guid.Empty ||
                before.CredentialId is not Guid previous || previous == Guid.Empty)
                return CredentialSetupOutcome.Conflict;
            var (writeGate, writeActor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (writeActor is null) return Map(writeGate);
            if (writeActor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var started = await QueryAsync(
                "SELECT control.begin_recipient_password_setup(@request,@org,@issuer,@subject,@sid,@nonce,@providerSubject,@credential)",
                request, organization, writeActor, nonce, subject, null, cancellationToken, previous);
            if (started is not bool accepted) throw new InvalidOperationException("Unexpected recipient setup dispatch result.");
            if (!accepted) return CredentialSetupOutcome.Denied;
            secret = recipientSecret.Bytes.ToArray();
            var observed = await provisioner.SetRecipientPasswordAsync(reservation, subject, previous, secret, cancellationToken);
            if (observed.State == ProviderProvisioningState.Unavailable) return CredentialSetupOutcome.Unavailable;
            if (observed.State != ProviderProvisioningState.RecipientPasswordObserved ||
                observed.CredentialId is not Guid credential || credential == Guid.Empty)
                return CredentialSetupOutcome.Conflict;
            var (finalGate, finalActor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (finalActor is null) return Map(finalGate);
            if (finalActor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var result = await QueryAsync(
                "SELECT control.observe_recipient_password_setup(@request,@org,@issuer,@subject,@sid,@nonce,@providerSubject,@credential)",
                request, organization, finalActor, nonce, subject, null, cancellationToken, credential);
            if (result is not bool recorded) throw new InvalidOperationException("Unexpected recipient setup observation result.");
            return recorded ? CredentialSetupOutcome.PasswordObserved : CredentialSetupOutcome.Denied;
        }
        catch (NpgsqlException) { return CredentialSetupOutcome.Unavailable; }
        catch (TimeoutException) { return CredentialSetupOutcome.Unavailable; }
        finally { if (secret is not null) CryptographicOperations.ZeroMemory(secret); }
    }

    // Development-only external enablement. Local business access is still
    // denied; uncertain dispatch requires explicit later compensation.
    internal async Task<CredentialSetupOutcome> EnableRecipientAsync(HttpContext context, Guid request,
        Guid organization, CancellationToken cancellationToken)
    {
        if (request == Guid.Empty || organization == Guid.Empty) return CredentialSetupOutcome.Denied;
        try
        {
            var (gate, actor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (actor is null) return Map(gate);
            if (actor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var lookup = await QueryAsync("SELECT control.resolve_provider_enablement_nonce(@request,@org,@issuer,@subject,@sid)",
                request, organization, actor, null, null, null, cancellationToken);
            if (lookup is DBNull) return CredentialSetupOutcome.Denied;
            if (lookup is not Guid nonce || nonce == Guid.Empty)
                throw new InvalidOperationException("Unexpected provider enablement lookup result.");
            var destination=await QueryAsync("SELECT control.resolve_recipient_enablement_email(@request,@org,@issuer,@subject,@sid,@auth)",
                request,organization,actor,null,null,null,cancellationToken,authenticationTime:true);
            if(destination is not string email) return CredentialSetupOutcome.Denied;
            var reservation = new ProviderEnrollmentReservation(organization, request, nonce);
            var before = await provisioner.InspectRecipientPasswordAsync(reservation, cancellationToken);
            if (before.State == ProviderProvisioningState.Unavailable) return CredentialSetupOutcome.Unavailable;
            if (before.State != ProviderProvisioningState.RecipientPasswordObserved ||
                !Guid.TryParseExact(before.Subject, "D", out var subject) || subject == Guid.Empty ||
                before.CredentialId is not Guid credential || credential == Guid.Empty)
                return CredentialSetupOutcome.Conflict;
            var (writeGate, writeActor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (writeActor is null) return Map(writeGate);
            if (writeActor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var started = await QueryAsync(
                "SELECT control.begin_provider_enablement(@request,@org,@issuer,@subject,@sid,@nonce,@providerSubject,@credential)",
                request, organization, writeActor, nonce, subject, null, cancellationToken, credential);
            if (started is not bool accepted) throw new InvalidOperationException("Unexpected enablement dispatch result.");
            if (!accepted) return CredentialSetupOutcome.Denied;
            var observed = await provisioner.EnableRecipientAsync(reservation, subject, credential, cancellationToken,email);
            if (observed.State == ProviderProvisioningState.Unavailable) return CredentialSetupOutcome.Unavailable;
            if (observed.State != ProviderProvisioningState.EnabledRecipientObserved || observed.CredentialId != credential || observed.VerifiedEmail != email)
                return CredentialSetupOutcome.Conflict;
            var (finalGate, finalActor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (finalActor is null) return Map(finalGate);
            if (finalActor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var result = await QueryAsync(
                "SELECT control.observe_bound_provider_enablement(@request,@org,@issuer,@subject,@sid,@auth,@nonce,@providerSubject,@credential,@email)",
                request, organization, finalActor, nonce, subject, null, cancellationToken, credential, authenticationTime:true,email:observed.VerifiedEmail);
            if (result is not bool recorded) throw new InvalidOperationException("Unexpected enablement observation result.");
            return recorded ? CredentialSetupOutcome.Claimed : CredentialSetupOutcome.Denied;
        }
        catch (NpgsqlException) { return CredentialSetupOutcome.Unavailable; }
        catch (TimeoutException) { return CredentialSetupOutcome.Unavailable; }
    }

    // The target bearer is independently validated by the normal middleware.
    // No target MFA requirement is inferred here: this is login evidence only.
    // Never use historical evidence alone to grant activation or business access.
    internal async Task<CredentialSetupOutcome> RecordTargetLoginAsync(HttpContext context, Guid request,
        Guid organization, CancellationToken cancellationToken)
    {
        if (request == Guid.Empty || organization == Guid.Empty) return CredentialSetupOutcome.Denied;
        var actor = CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
        if (actor is null || actor.Issuer != provisioner.Authority ||
            !System.Net.Http.Headers.AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(), out var header) ||
            !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(header.Parameter))
            return CredentialSetupOutcome.Denied;
        var now = DateTimeOffset.UtcNow;
        if (actor.AuthenticatedAt > now || now - actor.AuthenticatedAt >= TimeSpan.FromMinutes(5))
            return CredentialSetupOutcome.Denied;
        try
        {
            var state = await actorProvider.CheckAsync(header.Parameter, actor, cancellationToken);
            if (state != ProviderTokenState.Active)
                return state == ProviderTokenState.Inactive ? CredentialSetupOutcome.Denied : CredentialSetupOutcome.Unavailable;
            var lookup = await QueryAsync("SELECT control.resolve_verified_target_nonce(@request,@org,@issuer,@subject,@sid,@auth)",
                request, organization, actor, null, null, null, cancellationToken, authenticationTime: true);
            if (lookup is DBNull) return CredentialSetupOutcome.Denied;
            if (lookup is not Guid nonce || nonce == Guid.Empty)
                throw new InvalidOperationException("Unexpected target login lookup result.");
            var observation = await provisioner.InspectEnabledRecipientAsync(new(organization, request, nonce), cancellationToken);
            if (observation.State == ProviderProvisioningState.Unavailable) return CredentialSetupOutcome.Unavailable;
            if (observation.State != ProviderProvisioningState.EnabledRecipientObserved ||
                observation.Subject != actor.Subject || observation.CredentialId is not Guid credential || credential == Guid.Empty)
                return CredentialSetupOutcome.Conflict;
            state = await actorProvider.CheckAsync(header.Parameter, actor, cancellationToken);
            if (state != ProviderTokenState.Active)
                return state == ProviderTokenState.Inactive ? CredentialSetupOutcome.Denied : CredentialSetupOutcome.Unavailable;
            var result = await QueryAsync("SELECT control.record_verified_target_login(@request,@org,@issuer,@subject,@sid,@auth,@nonce,@credential)",
                request, organization, actor, nonce, null, null, cancellationToken, credential, authenticationTime: true);
            if (result is not bool recorded) throw new InvalidOperationException("Unexpected target login observation result.");
            return recorded ? CredentialSetupOutcome.Claimed : CredentialSetupOutcome.Denied;
        }
        catch (NpgsqlException) { return CredentialSetupOutcome.Unavailable; }
        catch (TimeoutException) { return CredentialSetupOutcome.Unavailable; }
    }

    private async Task<CredentialSetupOutcome> ExecuteHandoffAsync(HttpContext context, Guid request, Guid organization,
        byte[] digest, bool issue, CancellationToken cancellationToken)
    {
        try
        {
            if (request == Guid.Empty || organization == Guid.Empty) return CredentialSetupOutcome.Denied;
            var (gate, actor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (actor is null) return Map(gate);
            if (actor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var lookup = await QueryAsync("SELECT control.resolve_recipient_handoff_nonce(@request,@org,@issuer,@subject,@sid)",
                request, organization, actor, null, null, null, cancellationToken);
            if (lookup is DBNull) return CredentialSetupOutcome.Denied;
            if (lookup is not Guid nonce || nonce == Guid.Empty)
                throw new InvalidOperationException("Unexpected handoff lookup result.");
            var observation = await provisioner.InspectInitialPasswordAsync(new(organization, request, nonce), cancellationToken);
            if (observation.State == ProviderProvisioningState.Unavailable) return CredentialSetupOutcome.Unavailable;
            if (observation.State != ProviderProvisioningState.InitialPasswordObserved ||
                !Guid.TryParseExact(observation.Subject, "D", out var subject) || subject == Guid.Empty ||
                observation.CredentialId is not Guid credential || credential == Guid.Empty)
                return CredentialSetupOutcome.Conflict;
            var (finalGate, finalActor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (finalActor is null) return Map(finalGate);
            if (finalActor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var statement = issue
                ? "SELECT control.issue_recipient_handoff(@request,@org,@issuer,@subject,@sid,@nonce,@providerSubject,@credential,@digest)"
                : "SELECT control.confirm_recipient_handoff(@request,@org,@issuer,@subject,@sid,@nonce,@providerSubject,@credential,@digest)";
            var result = await QueryAsync(statement, request, organization, finalActor, nonce, subject, digest,
                cancellationToken, credential);
            if (result is not bool accepted) throw new InvalidOperationException("Unexpected handoff result.");
            return !accepted ? CredentialSetupOutcome.Denied : issue ? CredentialSetupOutcome.Issued : CredentialSetupOutcome.Claimed;
        }
        catch (NpgsqlException) { return CredentialSetupOutcome.Unavailable; }
        catch (TimeoutException) { return CredentialSetupOutcome.Unavailable; }
        finally { CryptographicOperations.ZeroMemory(digest); }
    }

    private async Task<CredentialSetupOutcome> ExecuteAsync(HttpContext context, Guid request, Guid organization,
        byte[] digest, bool issue, CancellationToken cancellationToken)
    {
        try
        {
            if (request == Guid.Empty || organization == Guid.Empty) return CredentialSetupOutcome.Denied;
            var (gate, actor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (actor is null) return Map(gate);
            if (actor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var lookup = await QueryAsync("SELECT control.resolve_credential_setup_nonce(@request,@org,@issuer,@subject,@sid)",
                request, organization, actor, null, null, null, cancellationToken);
            if (lookup is DBNull) return CredentialSetupOutcome.Denied;
            if (lookup is not Guid nonce || nonce == Guid.Empty)
                throw new InvalidOperationException("Unexpected credential setup lookup result.");
            var observation = await provisioner.InspectDisabledAsync(new(organization, request, nonce), cancellationToken);
            if (observation.State == ProviderProvisioningState.Unavailable) return CredentialSetupOutcome.Unavailable;
            if (observation.State != ProviderProvisioningState.Disabled ||
                !Guid.TryParseExact(observation.Subject, "D", out var subject) || subject == Guid.Empty)
                return CredentialSetupOutcome.Conflict;
            var (finalGate, finalActor) = await EnrollmentActorGate.CheckAsync(context, actorProvider, cancellationToken);
            if (finalActor is null) return Map(finalGate);
            if (finalActor.Issuer != provisioner.Authority) return CredentialSetupOutcome.Denied;
            var statement = issue
                ? "SELECT control.issue_credential_setup_authorization(@request,@org,@issuer,@subject,@sid,@nonce,@providerSubject,@digest)"
                : "SELECT control.claim_credential_setup_authorization(@request,@org,@issuer,@subject,@sid,@nonce,@providerSubject,@digest)";
            var result = await QueryAsync(statement, request, organization, finalActor, nonce, subject, digest, cancellationToken);
            if (result is not bool accepted) throw new InvalidOperationException("Unexpected credential setup result.");
            return !accepted ? CredentialSetupOutcome.Denied : issue ? CredentialSetupOutcome.Issued : CredentialSetupOutcome.Claimed;
        }
        catch (NpgsqlException) { return CredentialSetupOutcome.Unavailable; }
        catch (TimeoutException) { return CredentialSetupOutcome.Unavailable; }
        finally { CryptographicOperations.ZeroMemory(digest); }
    }

    private static CredentialSetupOutcome Map(EnrollmentApprovalOutcome outcome) =>
        outcome == EnrollmentApprovalOutcome.ProviderUnavailable ? CredentialSetupOutcome.Unavailable : CredentialSetupOutcome.Denied;

    private async Task<object?> QueryAsync(string statement, Guid request, Guid organization,
        VerifiedExternalIdentity actor, Guid? nonce, Guid? subject, byte[]? digest, CancellationToken cancellationToken, Guid? credential = null, bool authenticationTime = false,string? email=null)
    {
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(
            System.Data.IsolationLevel.ReadCommitted, cancellationToken);
        await using var command = new NpgsqlCommand(statement, connection, transaction);
        command.Parameters.AddWithValue("request", NpgsqlDbType.Uuid, request);
        command.Parameters.AddWithValue("org", NpgsqlDbType.Uuid, organization);
        command.Parameters.AddWithValue("issuer", NpgsqlDbType.Text, actor.Issuer);
        command.Parameters.AddWithValue("subject", NpgsqlDbType.Text, actor.Subject);
        command.Parameters.AddWithValue("sid", NpgsqlDbType.Text, actor.ProviderSessionId);
        if (nonce is Guid n) command.Parameters.AddWithValue("nonce", NpgsqlDbType.Uuid, n);
        if (subject is Guid s) command.Parameters.AddWithValue("providerSubject", NpgsqlDbType.Uuid, s);
        if (authenticationTime) command.Parameters.AddWithValue("auth", NpgsqlDbType.TimestampTz, actor.AuthenticatedAt.ToUniversalTime());
        if (digest is not null) command.Parameters.AddWithValue("digest", NpgsqlDbType.Bytea, digest);
        if(email is not null) command.Parameters.AddWithValue("email",NpgsqlDbType.Text,email);
        if (credential is Guid id) command.Parameters.AddWithValue("credential", NpgsqlDbType.Uuid, id);
        var result = await command.ExecuteScalarAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return result;
    }
}
