using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Platform.Api.Infrastructure;

namespace Platform.Api.Foundation;

internal sealed class ControlDatabaseHealthCheck : IHealthCheck
{
    private readonly IServiceScopeFactory scopeFactory;
    public ControlDatabaseHealthCheck(IServiceScopeFactory scopeFactory) => this.scopeFactory = scopeFactory;

    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context,
        CancellationToken cancellationToken = default)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ControlDbContext>();
        // A successful network connection alone is insufficient; require the baseline schema.
        var version = await db.SchemaMigrations.AnyAsync(m => m.Version == 1 &&
            m.Name == "control_registry", cancellationToken);
        var identityVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 2 &&
            m.Name == "identity_registry", cancellationToken);
        var externalVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 3 &&
            m.Name == "external_identities", cancellationToken);
        var bindingVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 4 &&
            m.Name == "customer_session_bindings", cancellationToken);
        var lifecycleVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 5 &&
            m.Name == "session_lifecycle", cancellationToken);
        var logoutVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 6 &&
            m.Name == "session_logout_barrier", cancellationToken);
        var scopeVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 7 &&
            m.Name == "organization_owned_accounts", cancellationToken);
        var continuousVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 8 &&
            m.Name == "continuous_customer_sessions", cancellationToken);
        var receiptVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 9 &&
            m.Name == "provider_logout_receipts", cancellationToken);
        var enrollmentVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 10 &&
            m.Name == "approved_enrollment", cancellationToken);
        var boundEnrollmentVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 11 &&
            m.Name == "bound_enrollment_approval", cancellationToken);
        var sessionApprovalVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 12 &&
            m.Name == "session_bound_enrollment_approval", cancellationToken);
        var activationVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 13 &&
            m.Name == "controlled_enrollment_activation", cancellationToken);
        var reservationVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 14 &&
            m.Name == "provider_enrollment_reservations", cancellationToken);
        var cancellationVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 15 &&
            m.Name == "provider_reservation_cancellation", cancellationToken);
        var providerStagingVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 16 &&
            m.Name == "verified_provider_staging", cancellationToken);
        var credentialSetupVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 17 &&
            m.Name == "credential_setup_authorization", cancellationToken);
        var initialCredentialVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 18 &&
            m.Name == "initial_credential_write", cancellationToken);
        var handoffVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 19 &&
            m.Name == "recipient_handoff_challenge", cancellationToken);
        var independentHandoffVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 20 &&
            m.Name == "independent_handoff_attestation", cancellationToken);
        var recipientPasswordVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 21 &&
            m.Name == "recipient_password_setup", cancellationToken);
        var providerEnablementVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 22 &&
            m.Name == "provider_enablement", cancellationToken);
        var verifiedTargetLoginVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 23 &&
            m.Name == "verified_target_login", cancellationToken);
        var localActivationVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 24 &&
            m.Name == "verified_local_activation", cancellationToken);
        var scopedAccountManagementVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 25 &&
            m.Name == "scoped_account_management", cancellationToken);
        var uniformSessionDeadlineVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 26 &&
            m.Name == "uniform_session_deadline", cancellationToken);
        var suspensionReconciliationVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 27 &&
            m.Name == "provider_suspension_reconciliation", cancellationToken);
        var managementAuthenticationVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 28 &&
            m.Name == "account_management_authentication_binding", cancellationToken);
        var administratorSessionVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 29 &&
            m.Name == "platform_administrator_sessions", cancellationToken);
        var administratorReauthenticationVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 30 &&
            m.Name == "administrator_grant_reauthentication", cancellationToken);
        var administratorLogoutVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 31 &&
            m.Name == "administrator_provider_logout", cancellationToken);
        var administratorManagementVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 32 &&
            m.Name == "administrator_session_management", cancellationToken);
        var administratorReconciliationVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 33 &&
            m.Name == "administrator_revocation_reconciliation", cancellationToken);
        var ownerMfaVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 34 &&
            m.Name == "organization_owner_mfa", cancellationToken);
        var identityRecoveryVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 35 &&
            m.Name == "identity_recovery_and_notifications", cancellationToken);
        var recoveryCompletionVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 36 &&
            m.Name == "verified_recovery_completion", cancellationToken);
        var recoveryStartVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 37 &&
            m.Name == "recovery_start_boundary", cancellationToken);
        var administratorRevocationWorkerVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 38 &&
            m.Name == "administrator_revocation_worker", cancellationToken);
        var expiredEnablementVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 39 &&
            m.Name == "expired_enablement_reconciliation", cancellationToken);
        var abandonedReservationVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 40 &&
            m.Name == "abandoned_reservation_observation", cancellationToken);
        var recoveryDispatchQueueVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 41 &&
            m.Name == "recovery_dispatch_queue", cancellationToken);
        var suspensionDispatchQueueVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 42 &&
            m.Name == "suspension_dispatch_queue", cancellationToken);
        var initialContactProofVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 43 &&
            m.Name == "initial_security_contact_proof", cancellationToken);
        var initialContactApprovalVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 44 &&
            m.Name == "initial_contact_approval", cancellationToken);
        var providerSecurityEventsVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 45 &&
            m.Name == "provider_security_event_receipts", cancellationToken);
        var providerEventReconciliationVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 46 &&
            m.Name == "provider_event_reconciliation", cancellationToken);
        var identityIntegrationBoundariesVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 47 &&
            m.Name == "identity_integration_boundaries", cancellationToken);
        var operationalIdentityWorkflowVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 48 &&
            m.Name == "operational_identity_workflow", cancellationToken);
        var ownerPolicyDriftAuditVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 49 &&
            m.Name == "owner_policy_drift_audit", cancellationToken);
        var ownerDesignationAndCustomerRevocationVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 50 &&
            m.Name == "owner_designation_and_customer_revocation", cancellationToken);
        var scopedOperatorSessionVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 51 &&
            m.Name == "scoped_operator_session", cancellationToken);
        var recipientOwnedSetupVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 52 &&
            m.Name == "recipient_owned_setup", cancellationToken);
        var enrolledProviderContactBindingVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 53 &&
            m.Name == "enrolled_provider_contact_binding", cancellationToken);
        var guardedRecoveryDeliveryVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 54 &&
            m.Name == "guarded_recovery_delivery", cancellationToken);
        var recoveryCompletionDeliveryBoundaryVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 55 &&
            m.Name == "recovery_completion_delivery_boundary", cancellationToken);
        var providerSecurityJournalVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 56 &&
            m.Name == "provider_security_journal", cancellationToken);
        var reviewedJournalReleaseVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 57 &&
            m.Name == "reviewed_journal_release", cancellationToken);
        var ownerPolicyMonitoringVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 58 &&
            m.Name == "owner_policy_monitoring", cancellationToken);
        var exactPlannedRestoreBarrierVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 59 &&
            m.Name == "exact_planned_restore_barrier", cancellationToken);
        var controlSecurityRevisionsVersion = await db.SchemaMigrations.AnyAsync(m => m.Version == 60 &&
            m.Name == "control_security_revisions", cancellationToken);
        if (!controlSecurityRevisionsVersion || !exactPlannedRestoreBarrierVersion || !ownerPolicyMonitoringVersion || !reviewedJournalReleaseVersion || !providerSecurityJournalVersion || !recoveryCompletionDeliveryBoundaryVersion || !guardedRecoveryDeliveryVersion || !enrolledProviderContactBindingVersion || !recipientOwnedSetupVersion || !scopedOperatorSessionVersion || !ownerDesignationAndCustomerRevocationVersion || !ownerPolicyDriftAuditVersion || !operationalIdentityWorkflowVersion || !identityIntegrationBoundariesVersion || !providerEventReconciliationVersion || !providerSecurityEventsVersion || !initialContactApprovalVersion || !initialContactProofVersion || !suspensionDispatchQueueVersion || !recoveryDispatchQueueVersion || !abandonedReservationVersion || !expiredEnablementVersion || !administratorRevocationWorkerVersion || !recoveryStartVersion || !recoveryCompletionVersion || !identityRecoveryVersion || !ownerMfaVersion || !administratorReconciliationVersion || !administratorManagementVersion || !administratorLogoutVersion || !administratorReauthenticationVersion || !administratorSessionVersion || !managementAuthenticationVersion || !suspensionReconciliationVersion || !uniformSessionDeadlineVersion || !scopedAccountManagementVersion || !localActivationVersion || !verifiedTargetLoginVersion || !providerEnablementVersion || !recipientPasswordVersion || !independentHandoffVersion || !handoffVersion || !initialCredentialVersion || !credentialSetupVersion || !providerStagingVersion || !cancellationVersion || !reservationVersion || !activationVersion || !sessionApprovalVersion || !boundEnrollmentVersion || !enrollmentVersion || !version || !identityVersion || !externalVersion || !bindingVersion || !lifecycleVersion || !logoutVersion || !scopeVersion || !continuousVersion || !receiptVersion) return HealthCheckResult.Unhealthy("Required schema migration missing.");
        // Verify read permissions and table/column mappings without returning registry data.
        await db.Organizations.Take(1).ToListAsync(cancellationToken);
        await db.TenantDatabases.Take(1).ToListAsync(cancellationToken);
        await db.Templates.Take(1).ToListAsync(cancellationToken);
        await db.IdentityAccounts.Take(1).ToListAsync(cancellationToken);
        await db.Memberships.Take(1).ToListAsync(cancellationToken);
        await db.CustomerSessions.Take(1).ToListAsync(cancellationToken);
        await db.ExternalIdentities.Take(1).ToListAsync(cancellationToken);
        await db.CustomerSessionBindings.Take(1).ToListAsync(cancellationToken);
        return HealthCheckResult.Healthy();
    }
}
