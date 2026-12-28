using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Platform.Api.Infrastructure;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

internal sealed class OwnerProviderMfaEligibilityRecord
{
    public Guid AccountId { get; set; }
    public string Issuer { get; set; } = null!;
    public string Subject { get; set; } = null!;
    public DateTimeOffset DesignationAt { get; set; }
    public DateTimeOffset ObservedAt { get; set; }
}

internal sealed class ProviderEventDenialRecord
{
    public string Issuer { get; set; } = null!;
}

internal sealed class CustomerSessionBindingRecord
{
    public string Issuer { get; set; } = null!;
    public string Subject { get; set; } = null!;
    public string ProviderSessionId { get; set; } = null!;
    public Guid AccountId { get; set; }
    public Guid SessionId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

// An organization eligibility result, NOT a branch/permission/entitlement grant.
internal sealed record ResolvedCustomerSession(Guid AccountId, Guid SessionId, Guid OrganizationId, bool OwnerMfaRequired = false);

internal sealed class CustomerSessionResolver(ControlDbContext db, TimeProvider clock)
{
    internal async Task<ResolvedCustomerSession?> ResolveAsync(
        ClaimsPrincipal principal, Guid requestedOrganizationId, CancellationToken cancellationToken)
    {
        var external = CustomerBearerAuthentication.GetVerifiedIdentity(principal);
        if (external is null || requestedOrganizationId == Guid.Empty) return null;

        // A single database statement reloads all authoritative identity and membership
        // state. No provider role, client account ID, or client session ID is trusted.
        var context = await (from binding in db.CustomerSessionBindings
                             join link in db.ExternalIdentities
                                 on new { binding.Issuer, binding.Subject, binding.AccountId }
                                 equals new { link.Issuer, link.Subject, link.AccountId }
                             join account in db.IdentityAccounts on binding.AccountId equals account.Id
                             join session in db.CustomerSessions
                                 on new { binding.SessionId, binding.AccountId }
                                 equals new { SessionId = session.Id, session.AccountId }
                             join membership in db.Memberships
                                 on new { session.AccountId, session.OrganizationId }
                                 equals new { membership.AccountId, membership.OrganizationId }
                             join organization in db.Organizations on session.OrganizationId equals organization.Id
                             where binding.Issuer == external.Issuer && binding.Subject == external.Subject &&
                                   binding.ProviderSessionId == external.ProviderSessionId && link.IsActive &&
                                   !db.ProviderEventDenials.Any(d => d.Issuer == external.Issuer)
                             select new { account, session, membership, organization,
                                 ownerPolicyObserved = db.OwnerProviderMfaEligibility.Any(p =>
                                    p.AccountId == account.Id && p.Issuer == external.Issuer &&
                                    p.Subject == external.Subject && p.DesignationAt == account.OwnerMfaRequiredSince &&
                                    external.AuthenticatedAt > p.ObservedAt) })
                            .SingleOrDefaultAsync(cancellationToken);
        if (context is null) return null;
        if (context.session.AuthenticatedAt != external.AuthenticatedAt ||
            !CustomerAuthenticationWindow.AllowsSession(external.AuthenticatedAt, clock.GetUtcNow())) return null;
        var a = context.account;
        var s = context.session;
        var m = context.membership;
        var o = context.organization;
        if (a.CredentialReauthenticateAfter is { } securitySince && external.AuthenticatedAt <= securitySince)
            return null;
        if (a.OwnerMfaRequiredSince is { } ownerSince &&
            (!context.ownerPolicyObserved || !s.OwnerMfaVerified || external.AuthenticatedAt <= ownerSince ||
             !CustomerBearerAuthentication.HasOwnerMfa(principal, clock.GetUtcNow())))
            return null;
        if (!CustomerAccessPolicy.AllowsOrganization(
                new(a.Id, a.IsActive),
                new(s.Id, s.AccountId, s.OrganizationId, SessionAudience.Customer, s.IssuedAt, s.ExpiresAt, s.RevokedAt),
                new(o.Id, o.Status == "active"),
                new(m.AccountId, m.OrganizationId, m.IsActive),
                requestedOrganizationId, clock.GetUtcNow()))
            return null;

        return new(a.Id, s.Id, o.Id, a.OwnerMfaRequiredSince is not null);
    }
}
