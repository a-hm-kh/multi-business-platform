using Microsoft.EntityFrameworkCore;
using Platform.Api.Modules.Organizations;
using Platform.Api.Modules.Identity;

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

    public DbSet<IdentityAccountRecord> IdentityAccounts => Set<IdentityAccountRecord>();
    public DbSet<OrganizationMembershipRecord> Memberships => Set<OrganizationMembershipRecord>();
    public DbSet<CustomerSessionRecord> CustomerSessions => Set<CustomerSessionRecord>();

    public DbSet<ExternalIdentityRecord> ExternalIdentities => Set<ExternalIdentityRecord>();

    public DbSet<CustomerSessionBindingRecord> CustomerSessionBindings => Set<CustomerSessionBindingRecord>();

    public DbSet<ProviderEventDenialRecord> ProviderEventDenials => Set<ProviderEventDenialRecord>();
    public DbSet<OwnerProviderMfaEligibilityRecord> OwnerProviderMfaEligibility => Set<OwnerProviderMfaEligibilityRecord>();

    protected override void OnModelCreating(ModelBuilder model)
    {
        model.HasDefaultSchema("control");
        var ownerPolicy = model.Entity<OwnerProviderMfaEligibilityRecord>();
        ownerPolicy.HasNoKey().ToView("owner_provider_mfa_eligibility");
        ownerPolicy.Property(x => x.AccountId).HasColumnName("account_id");
        ownerPolicy.Property(x => x.Issuer).HasColumnName("issuer");
        ownerPolicy.Property(x => x.Subject).HasColumnName("subject");
        ownerPolicy.Property(x => x.DesignationAt).HasColumnName("designation_at");
        ownerPolicy.Property(x => x.ObservedAt).HasColumnName("observed_at");
        var denials = model.Entity<ProviderEventDenialRecord>();
        denials.HasNoKey().ToView("active_provider_event_denials");
        denials.Property(x => x.Issuer).HasColumnName("issuer");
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
        var accounts = model.Entity<IdentityAccountRecord>();
        accounts.ToTable("identity_accounts").HasKey(x => x.Id);
        accounts.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
        accounts.Property(x => x.OrganizationId).HasColumnName("organization_id");
        accounts.Property(x => x.OwnerMfaRequiredSince).HasColumnName("owner_mfa_required_since");
        accounts.Property(x => x.CredentialReauthenticateAfter).HasColumnName("credential_reauthenticate_after");
        accounts.Property(x => x.IsActive).HasColumnName("is_active");
        accounts.Property(x => x.CreatedAt).HasColumnName("created_at");

        var memberships = model.Entity<OrganizationMembershipRecord>();
        memberships.ToTable("organization_memberships").HasKey(x => new { x.AccountId, x.OrganizationId });
        memberships.Property(x => x.AccountId).HasColumnName("account_id");
        memberships.Property(x => x.OrganizationId).HasColumnName("organization_id");
        memberships.Property(x => x.IsActive).HasColumnName("is_active");
        memberships.Property(x => x.CreatedAt).HasColumnName("created_at");
        memberships.HasIndex(x => x.AccountId).IsUnique();
        memberships.HasOne<IdentityAccountRecord>().WithMany().HasForeignKey(x => x.AccountId)
            .OnDelete(DeleteBehavior.Restrict);
        memberships.HasOne<OrganizationRecord>().WithMany().HasForeignKey(x => x.OrganizationId)
            .OnDelete(DeleteBehavior.Restrict);

        var sessions = model.Entity<CustomerSessionRecord>();
        sessions.ToTable("customer_sessions").HasKey(x => x.Id);
        sessions.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
        sessions.Property(x => x.AccountId).HasColumnName("account_id");
        sessions.Property(x => x.OrganizationId).HasColumnName("organization_id");
        sessions.Property(x => x.IssuedAt).HasColumnName("issued_at");
        sessions.Property(x => x.AuthenticatedAt).HasColumnName("authenticated_at");
        sessions.Property(x => x.OwnerMfaVerified).HasColumnName("owner_mfa_verified");
        sessions.Property(x => x.ExpiresAt).HasColumnName("expires_at");
        sessions.Property(x => x.RevokedAt).HasColumnName("revoked_at");
        sessions.HasOne<OrganizationMembershipRecord>().WithMany()
            .HasForeignKey(x => new { x.AccountId, x.OrganizationId }).OnDelete(DeleteBehavior.Restrict);
        var external = model.Entity<ExternalIdentityRecord>();
        external.ToTable("external_identities").HasKey(x => new { x.Issuer, x.Subject });
        external.Property(x => x.Issuer).HasColumnName("issuer").UseCollation("C");
        external.Property(x => x.Subject).HasColumnName("subject").UseCollation("C");
        external.Property(x => x.AccountId).HasColumnName("account_id");
        external.Property(x => x.IsActive).HasColumnName("is_active");
        external.Property(x => x.LinkedAt).HasColumnName("linked_at");
        external.HasIndex(x => x.AccountId);
        external.HasOne<IdentityAccountRecord>().WithMany().HasForeignKey(x => x.AccountId)
            .OnDelete(DeleteBehavior.Restrict);
        var bindings = model.Entity<CustomerSessionBindingRecord>();
        bindings.ToTable("customer_session_bindings").HasKey(x => new { x.Issuer, x.Subject, x.ProviderSessionId });
        bindings.Property(x => x.Issuer).HasColumnName("issuer").UseCollation("C");
        bindings.Property(x => x.Subject).HasColumnName("subject").UseCollation("C");
        bindings.Property(x => x.ProviderSessionId).HasColumnName("provider_session_id").UseCollation("C");
        bindings.Property(x => x.AccountId).HasColumnName("account_id");
        bindings.Property(x => x.SessionId).HasColumnName("session_id");
        bindings.Property(x => x.CreatedAt).HasColumnName("created_at");
        bindings.HasIndex(x => x.SessionId).IsUnique();
        bindings.HasOne<ExternalIdentityRecord>().WithMany()
            .HasForeignKey(x => new { x.Issuer, x.Subject, x.AccountId })
            .HasPrincipalKey(x => new { x.Issuer, x.Subject, x.AccountId }).OnDelete(DeleteBehavior.Restrict);
        bindings.HasOne<CustomerSessionRecord>().WithMany()
            .HasForeignKey(x => new { x.SessionId, x.AccountId })
            .HasPrincipalKey(x => new { x.Id, x.AccountId }).OnDelete(DeleteBehavior.Restrict);
    }
}
