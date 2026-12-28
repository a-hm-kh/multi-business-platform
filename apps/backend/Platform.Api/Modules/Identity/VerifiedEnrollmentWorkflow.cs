namespace Platform.Api.Modules.Identity;

internal enum EnrollmentPreparationStep { ProviderReservation, LocalStaging, CredentialAuthorization, CredentialClaim, InitialPassword, ReadyForRecipient }
internal sealed record EnrollmentPreparation(EnrollmentPreparationStep Step, bool Ready, string Outcome);

// Non-public application service. Composes the existing independent server
// capabilities without exposing reservation nonces, bootstrap credentials or
// raw handoff tickets. The database, live provider and signed request actors
// remain the authority for each transition; no successful previous step
// substitutes for authorization of the next. Any uncertain external write
// stops the workflow for existing supervised reconciliation.
internal sealed class VerifiedEnrollmentWorkflow(
    VerifiedProvisioningCoordinator coordinator,
    VerifiedCredentialSetup credentials,
    VerifiedBoundRecipientHandoff recipient,
    VerifiedLocalActivation activation)
{
    internal async Task<EnrollmentPreparation> PrepareAsync(HttpContext actor, Guid request, Guid organization, CancellationToken ct)
    {
        var provision = await coordinator.ProvisionAsync(actor, request, organization, ct);
        if (provision.Outcome != EnrollmentProvisioningOutcome.Bound)
            return new(EnrollmentPreparationStep.ProviderReservation, false, provision.Outcome.ToString());
        var staged = await coordinator.StageAsync(actor, request, organization, ct);
        if (staged.Outcome != EnrollmentStagingOutcome.Staged)
            return new(EnrollmentPreparationStep.LocalStaging, false, staged.Outcome.ToString());
        var issued = await credentials.IssueAsync(actor, request, organization, ct);
        using var ticket = issued.Ticket;
        if (issued.Outcome != CredentialSetupOutcome.Issued || ticket is null)
            return new(EnrollmentPreparationStep.CredentialAuthorization, false, issued.Outcome.ToString());
        var claim = await credentials.ClaimAsync(actor, request, organization, ticket, ct);
        if (claim != CredentialSetupOutcome.Claimed)
            return new(EnrollmentPreparationStep.CredentialClaim, false, claim.ToString());
        var write = await credentials.WriteInitialPasswordAsync(actor, request, organization, ticket, ct);
        return new(write == CredentialSetupOutcome.PasswordObserved ? EnrollmentPreparationStep.ReadyForRecipient :
            EnrollmentPreparationStep.InitialPassword, write == CredentialSetupOutcome.PasswordObserved, write.ToString());
    }

    // The independently authorized human verifier provides reviewed evidence
    // for the exact intended recipient, not a requester-controlled destination.
    internal Task<CredentialSetupOutcome> ApproveRecipientAsync(HttpContext verifier, Guid request, Guid organization,
        string reviewedEmail, Guid independentEvidence, CancellationToken ct) =>
        recipient.ApproveAsync(verifier, request, organization, reviewedEmail, independentEvidence, ct);

    internal Task<CredentialSetupOutcome> DeliverRecipientAsync(HttpContext originalActor, Guid request, Guid organization,
        CancellationToken ct) => recipient.IssueAsync(originalActor, request, organization, ct);

    internal Task<CredentialSetupOutcome> ConfirmRecipientAsync(HttpContext originalActor, Guid request, Guid organization,
        CredentialSetupTicket returned, CancellationToken ct) =>
        recipient.ConfirmAsync(originalActor, request, organization, returned, ct);

    // Independent verifier's current signed session, exact handoff and
    // recipient-owned secret are required by the existing DB transitions.
    // The secret remains caller-owned and must be cleared by its owner.
    internal async Task<CredentialSetupOutcome> AttestAndPrepareRecipientAsync(HttpContext verifier, Guid request,
        Guid organization, CredentialSetupTicket recipientSecret, CancellationToken ct)
    {
        var attested = await credentials.AttestHandoffAsync(verifier, request, organization, ct);
        if (attested != CredentialSetupOutcome.Claimed) return attested;
        var set = await credentials.SetRecipientPasswordAsync(verifier, request, organization, recipientSecret, ct);
        if (set != CredentialSetupOutcome.PasswordObserved) return set;
        return await credentials.EnableRecipientAsync(verifier, request, organization, ct);
    }

    internal async Task<CredentialSetupOutcome> ActivateAsync(HttpContext target, HttpContext verifier,
        Guid request, Guid organization, CancellationToken ct)
    {
        var actor = ActivationActorEvidence.Capture(verifier);
        if (actor is null) return CredentialSetupOutcome.Denied;
        var recorded = await credentials.RecordTargetLoginAsync(target, request, organization, ct);
        if (recorded != CredentialSetupOutcome.Claimed) return recorded;
        return await activation.ActivateAsync(target, actor, request, organization, ct);
    }

    internal Task<EnrollmentCancellationResult> CancelAsync(HttpContext actor, Guid request, Guid organization,
        CancellationToken ct) => coordinator.CancelAsync(actor, request, organization, ct);
}
