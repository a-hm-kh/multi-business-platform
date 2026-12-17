namespace Platform.Api.Modules.Identity;

// No email, password, token or provider-specific user object is stored.
internal sealed class ExternalIdentityRecord
{
    public string Issuer { get; set; } = null!;
    public string Subject { get; set; } = null!;
    public Guid AccountId { get; set; }
    public bool IsActive { get; set; }
    public DateTimeOffset LinkedAt { get; set; }
}
