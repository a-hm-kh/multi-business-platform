# Architecture — approved foundational direction; detailed design evolving
Centralized online-only multi-tenant modular monolith; independent PostgreSQL database per organization; branches share organization DB. No client database access or offline operational store. Separate Windows customer and privileged owner applications, unified mobile, public QR and storefront web.
## Boundaries
- Control plane: identity, memberships, tenant registry, provisioning, owner-controlled branches, templates, entitlements, subscriptions, backup and deployment registry.
- Tenant plane: catalog, stock, purchasing, sales, payments, accounting, reports, staff permissions and template-specific operations.
- Public plane: scoped QR sessions and storefront operations, no internal API privilege.
- Workers: provisioning, migrations, backup, exports, notifications; durable jobs and tenant-scoped outbox; independently controlled privileges.
- Shared services: localization, storage, audit, notification, telemetry and API contracts. Modules own their writes; templates call module interfaces; no duplicated ledger or stock logic.
## Request path
Client → TLS gateway → authenticated API → membership and license validation → trusted tenant resolution → branch and operation authorization → tenant DB transaction → audit/outbox → response. Admin API is separate, with separate audience and MFA. Public APIs resolve tenant via server-mapped public identifier and scoped session.
## Technology proposal
ASP.NET Core/C#, PostgreSQL, EF Core, REST/OpenAPI, SignalR for live updates; Linux/Docker, Git, CI, OpenTelemetry. Prefer WPF for Windows if hardware/RTL/update tests pass; compare Electron and Tauri using identical test cases. Flutter proposed for unified mobile; Next.js/TypeScript for public web. Redis only if measured need. No Kubernetes initially. Use supported versions verified before installation. Costs/provider eligibility not verified.
## Design constraints
Atomic tenant-local business posting; no distributed transaction across registry and tenant DB. Provisioning is a resumable state machine (requested → provisioning → verified → active; failure quarantined). Central branch registry owns creation; tenant projection reconciled before activation; branch operations fail closed on missing projection. Entitlements enforced server-side. Template extensions versioned; one primary template initially proposed, future composition possible, not approved.
## Repository proposal
apps/backend/modules/{identity,tenants,branches,authorization,licensing,billing,catalog,inventory,accounting,sales,purchasing,payments,reporting,audit,templates}; apps/{customer-desktop,admin-desktop,mobile,qr-web,storefront}; workers; database/{platform,tenant,migrations}; tests; infrastructure; docs. No brand hard-coded.

## Implemented source slice 0.2 (runtime verification pending)
`apps/backend/Platform.Api` contains an ASP.NET Core modular host, organization registry models and EF Core mappings, database readiness checks, and OpenAPI. `database/platform/migrations/0001_control_registry.sql` defines the first control-plane registry and five reference templates. The API has only read-only health endpoints and a development contract; no unauthenticated business API, identity or tenant routing exists. Local Postgres uses separate bootstrap, migration and runtime roles. The application cannot be started in a non-Development environment. The Compose host binding is loopback-only. A production deployment is not supported.
Remaining: full identity/authorization design, tenant database provisioning and routing, admin boundary, module contracts, role/branch/entitlement policies and independent restore. Do not equate control-plane registry with an implemented isolated tenant platform.
