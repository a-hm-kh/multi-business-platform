namespace Platform.Api.Modules.Organizations;

internal sealed class BusinessTemplate
{
    public string Code { get; set; } = null!;
}

internal sealed class OrganizationRecord
{
    public Guid Id { get; set; }
    public string Name { get; set; } = null!;
    public string TemplateCode { get; set; } = null!;
    public string Status { get; set; } = null!;
    public string BaseCurrency { get; set; } = null!;
    public string TimeZone { get; set; } = null!;
    public string Language { get; set; } = null!;
    public DateTime CreatedAt { get; set; }
}

internal sealed class TenantDatabaseRecord
{
    public Guid OrganizationId { get; set; }
    public string ServerRef { get; set; } = null!;
    public string DatabaseName { get; set; } = null!;
    public string CredentialRef { get; set; } = null!;
    public int SchemaVersion { get; set; }
}
