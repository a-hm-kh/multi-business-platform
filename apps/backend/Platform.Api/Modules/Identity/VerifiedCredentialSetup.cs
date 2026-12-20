using System.Security.Cryptography;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

internal enum CredentialSetupOutcome { Denied, Unavailable, Conflict, Issued, Claimed }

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
// No password, delivery, provider mutation, target login or activation.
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
        VerifiedExternalIdentity actor, Guid? nonce, Guid? subject, byte[]? digest, CancellationToken cancellationToken)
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
        if (nonce is Guid n && subject is Guid s && digest is not null)
        {
            command.Parameters.AddWithValue("nonce", NpgsqlDbType.Uuid, n);
            command.Parameters.AddWithValue("providerSubject", NpgsqlDbType.Uuid, s);
            command.Parameters.AddWithValue("digest", NpgsqlDbType.Bytea, digest);
        }
        var result = await command.ExecuteScalarAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return result;
    }
}
