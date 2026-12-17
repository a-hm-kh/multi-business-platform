using Microsoft.EntityFrameworkCore;
using Platform.Api.Modules.Organizations;

namespace Platform.Api.Infrastructure;

internal sealed class SchemaMigration
{
    public int Version { get; set; }
    public string Name { get; set; } = null!;
    public DateTime AppliedAt { get; set; }
}

// Read-only at this milestone, both in code and at the database privilege layer.
// DDL is applied by the separate migration role, never by the API.
internal sealed class ControlDbContext : DbContext
{
    public ControlDbContext(DbContextOptions<ControlDbContext> options) : base(options) { }

    public DbSet<SchemaMigration> SchemaMigrations => Set<SchemaMigration>();
    public DbSet<BusinessTemplate> Templates => Set<BusinessTemplate>();
    public DbSet<OrganizationRecord> Organizations => Set<OrganizationRecord>();
    public DbSet<TenantDatabaseRecord> TenantDatabases => Set<TenantDatabaseRecord>();

    protected override void OnModelCreating(ModelBuilder model)
    {
        model.HasDefaultSchema("control");
        var migrations = model.Entity<SchemaMigration>();
        migrations.ToTable("schema_migrations").HasKey(x => x.Version);
        migrations.Property(x => x.Version).HasColumnName("version").ValueGeneratedNever();
        migrations.Property(x => x.Name).HasColumnName("name");
        migrations.Property(x => x.AppliedAt).HasColumnName("applied_at");

        var templates = model.Entity<BusinessTemplate>();
        templates.ToTable("templates").HasKey(x => x.Code);
        templates.Property(x => x.Code).HasColumnName("code");

        var organizations = model.Entity<OrganizationRecord>();
        organizations.ToTable("organizations").HasKey(x => x.Id);
        organizations.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
        organizations.Property(x => x.Name).HasColumnName("name");
        organizations.Property(x => x.TemplateCode).HasColumnName("template_code");
        organizations.Property(x => x.Status).HasColumnName("status");
        organizations.Property(x => x.BaseCurrency).HasColumnName("base_currency");
        organizations.Property(x => x.TimeZone).HasColumnName("time_zone");
        organizations.Property(x => x.Language).HasColumnName("language");
        organizations.Property(x => x.CreatedAt).HasColumnName("created_at");
        organizations.HasOne<BusinessTemplate>().WithMany().HasForeignKey(x => x.TemplateCode)
            .OnDelete(DeleteBehavior.Restrict);

        var databases = model.Entity<TenantDatabaseRecord>();
        databases.ToTable("tenant_databases").HasKey(x => x.OrganizationId);
        databases.Property(x => x.OrganizationId).HasColumnName("organization_id").ValueGeneratedNever();
        databases.Property(x => x.ServerRef).HasColumnName("server_ref");
        databases.Property(x => x.DatabaseName).HasColumnName("database_name");
        databases.Property(x => x.CredentialRef).HasColumnName("credential_ref");
        databases.Property(x => x.SchemaVersion).HasColumnName("schema_version");
        databases.HasIndex(x => new { x.ServerRef, x.DatabaseName }).IsUnique();
        databases.HasIndex(x => x.CredentialRef).IsUnique();
        databases.HasOne<OrganizationRecord>().WithOne().HasForeignKey<TenantDatabaseRecord>(x => x.OrganizationId)
            .OnDelete(DeleteBehavior.Restrict);
    }
}
