namespace Platform.Api.Modules.Identity;

// Internal metadata, never HTTP request models. Customer sessions are stored
// separately from any future privileged administrative session store.
internal sealed class IdentityAccountRecord
{
    public Guid Id { get; set; }
    public Guid? OrganizationId { get; set; }
    public DateTimeOffset? OwnerMfaRequiredSince { get; set; }
    public DateTimeOffset? CredentialReauthenticateAfter { get; set; }
    public bool IsActive { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

internal sealed class OrganizationMembershipRecord
{
    public Guid AccountId { get; set; }
    public Guid OrganizationId { get; set; }
    public bool IsActive { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

internal sealed class CustomerSessionRecord
{
    public Guid Id { get; set; }
    public Guid AccountId { get; set; }
    public Guid OrganizationId { get; set; }
    public DateTimeOffset IssuedAt { get; set; }
    public DateTimeOffset? AuthenticatedAt { get; set; }
    public bool OwnerMfaVerified { get; set; }
    public DateTimeOffset? ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
}
