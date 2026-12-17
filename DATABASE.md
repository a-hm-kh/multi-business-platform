# Database design — conceptual, not final DDL
Control DB: Organization(id, status, template, base currency, timezone, language); TenantDatabase(org_id, server_ref, secret_ref, schema_version); Identity; Membership(identity_id, org_id); BranchRegistry(org_id, branch_id, status); License; Entitlement; Subscription; BillingStatement; ProvisioningJob; BackupRecord; ReleaseRecord; AdminAudit.
Tenant DB: Branch; Employee; Role; Permission; RoleAssignment; BranchGrant; Product; Variant; Unit; Location; Lot; StockMovement; CostLayer/CostBalance; StockCount; Supplier; Customer; Purchase; PurchaseLine; Receipt; Order; Invoice; InvoiceLine; Payment; Allocation; Register; RegisterSession; Account; Period; Journal; JournalLine; ExchangeRate; AuditEvent; Outbox; IdempotencyRecord; Table; Menu; Recipe; RecipeLine; KitchenTicket; Medicine; Shipment; Coupon.
## Logical ERD
```mermaid
erDiagram
 ORGANIZATION ||--|| TENANT_DATABASE : owns
 ORGANIZATION ||--o{ MEMBERSHIP : grants
 IDENTITY ||--o{ MEMBERSHIP : holds
 ORGANIZATION ||--o{ BRANCH_REGISTRY : owns
 ORGANIZATION ||--o{ LICENSE : holds
 BRANCH ||--o{ INVOICE : issues
 BRANCH ||--o{ STOCK_MOVEMENT : records
 PRODUCT ||--o{ VARIANT : contains
 VARIANT ||--o{ LOT : tracks
 INVOICE ||--|{ INVOICE_LINE : contains
 INVOICE ||--o{ PAYMENT_ALLOCATION : settles
 PAYMENT ||--o{ PAYMENT_ALLOCATION : allocates
 PERIOD ||--o{ JOURNAL : contains
 JOURNAL ||--|{ JOURNAL_LINE : contains
 ACCOUNT ||--o{ JOURNAL_LINE : posts
```
Relationships spanning databases are logical, not SQL foreign keys. Tenant credentials cannot access other DBs. Runtime roles cannot provision or migrate. All branch-sensitive queries scope by authorized branch; organization-wide reports require explicit permission. Decimal money/quantity, immutable posted records, UTC instants and local business date, unique invoice numbering policy pending. Idempotency scoped to tenant/operation/client key with request hash. Concurrency: lock affected inventory/cost rows in consistent order; enforce stock policy and retry serialization failures. Ledger balancing enforced at posting boundary and DB integrity layer; exact precision and constraints require accounting approval. No tenant physical schema or tenant migrations created yet.

## Physical schema slice 0.2
Migration 0001 creates `control.schema_migrations`, `control.templates`, `control.organizations` and `control.tenant_databases`. The organization identifier is supplied as UUID, template is constrained by reference table, and the registry prohibits duplicate database target pairs and secret references. No database password belongs in this registry. Foreign keys are internal to the control database. Status values are reserved for later provisioning; state-transition enforcement and actual provisioning do not exist yet. Currency and timezone checks are syntactic only; authoritative validation belongs to the later service.
The bootstrap creates a read-only runtime role and a separate schema-owning migrator. The API uses the runtime role. The initial script uses an advisory transaction lock and a migration marker; future migration checksum and compatibility policy must be implemented before real tenant schema evolution. EF Core mappings are in ControlDbContext. No runtime database verification has yet occurred.
