namespace Platform.Api.Modules.Identity;

// These records describe authoritative server-side state only. They are NOT
// request DTOs, authentication tokens, or evidence that a caller is authenticated.
// Future authenticated adapters must resolve and reload these values from trusted
// identity/session and control-plane storage for each protected operation.
public enum SessionAudience { Unknown = 0, Customer = 1, PlatformAdministration = 2, Public = 3 }

public sealed record AccountAccessState(Guid AccountId, bool IsActive);
public sealed record CustomerSessionState(
    Guid SessionId, Guid AccountId, Guid OrganizationId, SessionAudience Audience,
    DateTimeOffset IssuedAt, DateTimeOffset? ExpiresAt, DateTimeOffset? RevokedAt);
public sealed record OrganizationAccessState(Guid OrganizationId, bool IsActive);
public sealed record MembershipAccessState(Guid AccountId, Guid OrganizationId, bool IsActive);

/// <summary>
/// Deny-by-default, provider-neutral customer organization access prerequisite.
/// A positive result is NOT permission for a branch, operation, licensed feature,
/// or administrative endpoint. No HTTP endpoint consumes this policy yet.
/// </summary>
public static class CustomerAccessPolicy
{
    public static bool AllowsOrganization(
        AccountAccessState? account,
        CustomerSessionState? session,
        OrganizationAccessState? organization,
        MembershipAccessState? membership,
        Guid requestedOrganizationId,
        DateTimeOffset now)
    {
        if (account is null || session is null || organization is null || membership is null)
            return false;
        if (account.AccountId == Guid.Empty || session.SessionId == Guid.Empty ||
            requestedOrganizationId == Guid.Empty)
            return false;
        if (!account.IsActive || !organization.IsActive || !membership.IsActive ||
            session.Audience != SessionAudience.Customer || session.RevokedAt.HasValue)
            return false;
        // DEC-028: no idle deadline; a finite, non-extending absolute deadline is mandatory.
        // The resolver and database additionally bind it to the original signed auth_time.
        if (session.IssuedAt > now || session.ExpiresAt is not { } deadline ||
            deadline <= now || deadline <= session.IssuedAt ||
            deadline - session.IssuedAt > TimeSpan.FromHours(12))
            return false;

        // A request selector is never authoritative. Every identity and organization
        // reference must match the independently resolved server-side records.
        return session.AccountId == account.AccountId &&
            membership.AccountId == account.AccountId &&
            session.OrganizationId == organization.OrganizationId &&
            membership.OrganizationId == organization.OrganizationId &&
            requestedOrganizationId == organization.OrganizationId;
    }
}
