using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class CustomerAccessPolicyTests
{
    private static readonly Guid AccountId = Guid.Parse("1d714ec0-f1bf-4ce8-84cf-c171bb68db9b");
    private static readonly Guid OrganizationId = Guid.Parse("8c76d3c3-403c-4c8f-a32b-135838be44c4");
    private static readonly Guid OtherId = Guid.Parse("6450ec18-cab5-4072-bca0-6a6e53c8c442");
    private static readonly DateTimeOffset Now = new(2026, 12, 17, 12, 0, 0, TimeSpan.Zero);

    private static AccountAccessState Account => new(AccountId, true);
    private static CustomerSessionState Session =>
        new(Guid.Parse("31186918-9b82-4485-9a9d-b0d6111931da"), AccountId, OrganizationId,
            SessionAudience.Customer, Now.AddMinutes(-5), Now.AddMinutes(5), null);
    private static OrganizationAccessState Organization => new(OrganizationId, true);
    private static MembershipAccessState Membership => new(AccountId, OrganizationId, true);

    [Fact]
    public void MatchingActiveCustomerContextIsEligible() =>
        Assert.True(CustomerAccessPolicy.AllowsOrganization(Account, Session, Organization, Membership, OrganizationId, Now));

    [Theory]
    [InlineData("account")]
    [InlineData("session")]
    [InlineData("organization")]
    [InlineData("membership")]
    public void MissingAuthoritativeRecordIsDenied(string missing) =>
        Assert.False(CustomerAccessPolicy.AllowsOrganization(
            missing == "account" ? null : Account,
            missing == "session" ? null : Session,
            missing == "organization" ? null : Organization,
            missing == "membership" ? null : Membership, OrganizationId, Now));

    [Theory]
    [InlineData("account")]
    [InlineData("organization")]
    [InlineData("membership")]
    public void InactiveRecordIsDenied(string inactive) =>
        Assert.False(CustomerAccessPolicy.AllowsOrganization(
            Account with { IsActive = inactive != "account" }, Session,
            Organization with { IsActive = inactive != "organization" },
            Membership with { IsActive = inactive != "membership" }, OrganizationId, Now));

    [Theory]
    [InlineData(SessionAudience.PlatformAdministration)]
    [InlineData(SessionAudience.Public)]
    [InlineData(SessionAudience.Unknown)]
    [InlineData((SessionAudience)999)]
    public void NonCustomerAudiencesAreDenied(SessionAudience audience) =>
        Assert.False(CustomerAccessPolicy.AllowsOrganization(Account,
            Session with { Audience = audience }, Organization, Membership, OrganizationId, Now));

    [Fact]
    public void RevokedSessionIsDenied() =>
        Assert.False(CustomerAccessPolicy.AllowsOrganization(Account,
            Session with { RevokedAt = Now.AddSeconds(-1) }, Organization, Membership, OrganizationId, Now));

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    public void ExpiredSessionIsDenied(int minutes) =>
        Assert.False(CustomerAccessPolicy.AllowsOrganization(Account,
            Session with { ExpiresAt = Now.AddMinutes(minutes) }, Organization, Membership, OrganizationId, Now));

    [Fact]
    public void FutureIssuedSessionIsDenied() =>
        Assert.False(CustomerAccessPolicy.AllowsOrganization(Account,
            Session with { IssuedAt = Now.AddMinutes(1) }, Organization, Membership, OrganizationId, Now));

    [Theory]
    [InlineData("request")]
    [InlineData("session-organization")]
    [InlineData("membership-organization")]
    [InlineData("organization")]
    [InlineData("session-account")]
    [InlineData("membership-account")]
    [InlineData("account")]
    public void MismatchedAccountOrOrganizationIsDenied(string mismatched)
    {
        var session = Session with
        {
            AccountId = mismatched == "session-account" ? OtherId : AccountId,
            OrganizationId = mismatched == "session-organization" ? OtherId : OrganizationId
        };
        var membership = Membership with
        {
            AccountId = mismatched == "membership-account" ? OtherId : AccountId,
            OrganizationId = mismatched == "membership-organization" ? OtherId : OrganizationId
        };
        Assert.False(CustomerAccessPolicy.AllowsOrganization(
            Account with { AccountId = mismatched == "account" ? OtherId : AccountId },
            session, Organization with { OrganizationId = mismatched == "organization" ? OtherId : OrganizationId },
            membership, mismatched == "request" ? OtherId : OrganizationId, Now));
    }

    [Fact]
    public void EmptySessionIdIsDenied() =>
        Assert.False(CustomerAccessPolicy.AllowsOrganization(Account,
            Session with { SessionId = Guid.Empty }, Organization, Membership, OrganizationId, Now));

    [Fact]
    public void AllEmptyAccountIdsAreDeniedEvenWhenTheyMatch() =>
        Assert.False(CustomerAccessPolicy.AllowsOrganization(new(Guid.Empty, true),
            Session with { AccountId = Guid.Empty }, Organization,
            Membership with { AccountId = Guid.Empty }, OrganizationId, Now));

    [Fact]
    public void AllEmptyOrganizationIdsAreDeniedEvenWhenTheyMatch() =>
        Assert.False(CustomerAccessPolicy.AllowsOrganization(Account,
            Session with { OrganizationId = Guid.Empty }, new(Guid.Empty, true),
            Membership with { OrganizationId = Guid.Empty }, Guid.Empty, Now));

    [Fact]
    public void SessionIsEligibleAtItsIssueInstant() =>
        Assert.True(CustomerAccessPolicy.AllowsOrganization(Account,
            Session with { IssuedAt = Now }, Organization, Membership, OrganizationId, Now));

    [Theory]
    [InlineData(1, true)]
    [InlineData(6, true)]
    [InlineData(11, true)]
    [InlineData(12, false)]
    [InlineData(24, false)]
    [InlineData(72, false)]
    public void FiniteSessionUsesAbsoluteDeadlineWithoutIdleTimeout(int hours, bool expected)
    {
        var issued = Now.AddHours(-hours);
        Assert.Equal(expected, CustomerAccessPolicy.AllowsOrganization(Account,
            Session with { IssuedAt = issued, ExpiresAt = issued.AddHours(12) },
            Organization, Membership, OrganizationId, Now));
    }

    [Fact]
    public void MissingOrExtendedDeadlineIsDenied()
    {
        Assert.False(CustomerAccessPolicy.AllowsOrganization(Account, Session with { ExpiresAt = null },
            Organization, Membership, OrganizationId, Now));
        Assert.False(CustomerAccessPolicy.AllowsOrganization(Account, Session with { ExpiresAt = Session.IssuedAt.AddHours(12).AddSeconds(1) },
            Organization, Membership, OrganizationId, Now));
    }

    [Fact]
    public void OldOpenEndedRevokedSessionRemainsDenied() =>
        Assert.False(CustomerAccessPolicy.AllowsOrganization(Account,
            Session with { IssuedAt = Now.AddDays(-3), ExpiresAt = null, RevokedAt = Now.AddHours(-1) },
            Organization, Membership, OrganizationId, Now));

    [Fact]
    public void ZeroDurationSessionIsDenied() =>
        Assert.False(CustomerAccessPolicy.AllowsOrganization(Account,
            Session with { IssuedAt = Now, ExpiresAt = Now }, Organization, Membership, OrganizationId, Now));
}
