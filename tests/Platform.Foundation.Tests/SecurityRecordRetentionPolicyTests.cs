using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class SecurityRecordRetentionPolicyTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 18, 12, 0, 0, TimeSpan.Zero);
    private static readonly RetentionEvidence Complete = new(
        PolicyReviewComplete: true, LegalHoldStatusKnown: true,
        ReplayProtectionVerified: true, DenialStatePreserved: true, ProviderCredentialsUnusable: true,
        ReissuePrevented: true, DelayedDeliveryReconciled: true,
        BackupRestoreReconciled: true, EncryptedArchiveVerified: true,
        LastPossibleAcceptedCredentialExpiry: Now.AddMinutes(-5));

    [Theory]
    [InlineData(89, 0)]
    [InlineData(90, 2)]
    [InlineData(91, 2)]
    public void ReceiptAgeBoundary(int days, int expected)
        => Assert.Equal((RetentionDisposition)expected, SecurityRecordRetentionPolicy.Assess(SecurityRecordClass.LogoutReceipt,
            Now.AddDays(-days), Now, Complete));

    [Fact]
    public void ReceiptOneTickBeforeDeadlineIsRetained()
        => Assert.Equal(RetentionDisposition.Retain, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.LogoutReceipt, Now.AddDays(-90).AddTicks(1), Now, Complete));

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    public void MissingReceiptProofOrHoldPreventsPurge(int missing)
    {
        var evidence = missing switch
        {
            0 => Complete with { PolicyReviewComplete = false },
            1 => Complete with { LegalHoldStatusKnown = false },
            2 => Complete with { UnderHold = true },
            3 => Complete with { ReplayProtectionVerified = false },
            4 => Complete with { ReissuePrevented = false },
            5 => Complete with { DelayedDeliveryReconciled = false },
            6 => Complete with { BackupRestoreReconciled = false },
            _ => Complete with { DenialStatePreserved = false }
        };
        Assert.Equal(RetentionDisposition.Retain, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.LogoutReceipt, Now.AddYears(-2), Now, evidence));
    }

    [Fact]
    public void AuditUsesCalendarMonthsAndRequiresVerifiedArchiveAndRestore()
    {
        Assert.Equal(RetentionDisposition.Retain, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.SecurityAudit, Now.AddDays(-89), Now, Complete));
        Assert.Equal(RetentionDisposition.ArchiveCandidate, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.SecurityAudit, Now.AddDays(-90), Now, Complete));
        Assert.Equal(RetentionDisposition.ArchiveCandidate, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.SecurityAudit, Now.AddMonths(-12).AddTicks(1), Now, Complete));
        Assert.Equal(RetentionDisposition.PurgeCandidate, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.SecurityAudit, Now.AddMonths(-12), Now, Complete));
        Assert.NotEqual(RetentionDisposition.PurgeCandidate, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.SecurityAudit, Now.AddYears(-2), Now,
            Complete with { EncryptedArchiveVerified = false }));
        Assert.NotEqual(RetentionDisposition.PurgeCandidate, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.SecurityAudit, Now.AddYears(-2), Now,
            Complete with { BackupRestoreReconciled = false }));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    public void BarrierCannotBePurgedByAgeOrIncompleteProof(int missing)
    {
        var evidence = missing switch
        {
            0 => new RetentionEvidence(),
            1 => Complete with { ProviderCredentialsUnusable = false },
            2 => Complete with { ReplayProtectionVerified = false },
            3 => Complete with { ReissuePrevented = false },
            4 => Complete with { DelayedDeliveryReconciled = false },
            5 => Complete with { BackupRestoreReconciled = false },
            6 => Complete with { LastPossibleAcceptedCredentialExpiry = null },
            7 => Complete with { LastPossibleAcceptedCredentialExpiry = Now.AddMinutes(-5).AddTicks(1) },
            8 => Complete with { LastPossibleAcceptedCredentialExpiry = Now.AddMinutes(1) },
            9 => Complete with { UnderHold = true },
            _ => Complete with { LastPossibleAcceptedCredentialExpiry = Now.AddYears(-3) }
        };
        Assert.Equal(RetentionDisposition.Retain, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.RevocationBarrier, Now.AddYears(-2), Now, evidence));
    }

    [Fact]
    public void BarrierOnlyBecomesCandidateWithAllSafetyProofs()
        => Assert.Equal(RetentionDisposition.PurgeCandidate, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.RevocationBarrier, Now.AddDays(-1), Now, Complete));

    [Fact]
    public void LeapDayAuditAnniversaryUsesUtcCalendar()
    {
        var recorded = new DateTimeOffset(2024, 2, 29, 12, 0, 0, TimeSpan.Zero);
        var deadline = new DateTimeOffset(2025, 2, 28, 12, 0, 0, TimeSpan.Zero);
        Assert.Equal(RetentionDisposition.ArchiveCandidate, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.SecurityAudit, recorded, deadline.AddTicks(-1), Complete));
        Assert.Equal(RetentionDisposition.PurgeCandidate, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.SecurityAudit, recorded, deadline, Complete));
        Assert.Equal(RetentionDisposition.Retain, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.SecurityAudit, recorded, deadline, Complete with { UnderHold = true }));
    }

    [Fact]
    public void FinancialUnknownFutureAndUnreviewedRecordsRemainUntouched()
    {
        foreach (var kind in new[] { SecurityRecordClass.FinancialAudit, SecurityRecordClass.Unknown })
            Assert.Equal(RetentionDisposition.Retain, SecurityRecordRetentionPolicy.Assess(
                kind, Now.AddYears(-2), Now, Complete));
        Assert.Equal(RetentionDisposition.Retain, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.SecurityAudit, Now.AddSeconds(1), Now, Complete));
        Assert.Equal(RetentionDisposition.Retain, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.SecurityAudit, DateTimeOffset.UnixEpoch, Now, Complete));
        Assert.Equal(RetentionDisposition.Retain, SecurityRecordRetentionPolicy.Assess(
            SecurityRecordClass.SecurityAudit, Now.AddYears(-2), Now, new RetentionEvidence()));
    }
}
