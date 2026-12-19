namespace Platform.Api.Modules.Identity;

// DEC-027: a read-only eligibility assessment, never a deletion authorization.
// Proofs are supplied by future trusted reconciliation/retention services, not clients.
// No cleanup job, database write grant, or production route is enabled here.
internal enum SecurityRecordClass { LogoutReceipt, SecurityAudit, RevocationBarrier, FinancialAudit, Unknown }
internal enum RetentionDisposition { Retain, ArchiveCandidate, PurgeCandidate }
internal sealed record RetentionEvidence(
    bool PolicyReviewComplete = false,
    bool LegalHoldStatusKnown = false,
    bool UnderHold = false,
    bool ReplayProtectionVerified = false,
    bool DenialStatePreserved = false,
    bool ProviderCredentialsUnusable = false,
    bool ReissuePrevented = false,
    bool DelayedDeliveryReconciled = false,
    bool BackupRestoreReconciled = false,
    bool EncryptedArchiveVerified = false,
    DateTimeOffset? LastPossibleAcceptedCredentialExpiry = null);

internal static class SecurityRecordRetentionPolicy
{
    internal static RetentionDisposition Assess(SecurityRecordClass kind, DateTimeOffset recordedAt,
        DateTimeOffset now, RetentionEvidence evidence)
    {
        if (recordedAt > now || recordedAt <= DateTimeOffset.UnixEpoch ||
            !evidence.PolicyReviewComplete || !evidence.LegalHoldStatusKnown || evidence.UnderHold)
            return RetentionDisposition.Retain;

        var oldEnough = now - recordedAt >= TimeSpan.FromDays(90);
        var auditDeadlineReached = recordedAt.UtcDateTime.Year < 9999 &&
            recordedAt.ToUniversalTime().AddMonths(12) <= now;
        var replaySafe = evidence.ReplayProtectionVerified &&
            evidence.ReissuePrevented && evidence.DelayedDeliveryReconciled &&
            evidence.BackupRestoreReconciled;

        return kind switch
        {
            SecurityRecordClass.LogoutReceipt when oldEnough && replaySafe && evidence.DenialStatePreserved
                => RetentionDisposition.PurgeCandidate,
            SecurityRecordClass.SecurityAudit when auditDeadlineReached &&
                evidence.EncryptedArchiveVerified && evidence.BackupRestoreReconciled
                => RetentionDisposition.PurgeCandidate,
            SecurityRecordClass.SecurityAudit when oldEnough
                => RetentionDisposition.ArchiveCandidate,
            SecurityRecordClass.RevocationBarrier when replaySafe &&
                evidence.ProviderCredentialsUnusable &&
                evidence.LastPossibleAcceptedCredentialExpiry is { } expiry &&
                expiry >= recordedAt && expiry <= now &&
                now - expiry >= TimeSpan.FromMinutes(5)
                => RetentionDisposition.PurgeCandidate,
            _ => RetentionDisposition.Retain
        };
    }
}
