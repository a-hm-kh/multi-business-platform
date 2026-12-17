# Decision register
## Confirmed
- DEC-001: founders and AI, no hired developers (user option A).
- DEC-002: routine technical decisions delegated; ask only about significant features/decisions. Original specification remains binding.
- Source-confirmed: online only v1, separate DB per organization, owner-only branch creation/management, Windows customer/admin, unified mobile, QR web, Arabic/English, all templates, double entry, all three commercial models.
## Approved foundational bundle — 17 December 2026
Founder response: “معتمد، ابدأ البرمجة” to the DEC-003–005 proposal.
- DEC-003: modular monolith, control/tenant separation, independent privileged admin API.
- DEC-004: ASP.NET Core/C#, PostgreSQL, EF Core, REST/OpenAPI, Linux/Docker, Git; WPF/Electron/Tauri gate, Flutter and Next.js provisional. Verify supported releases before setup.
- DEC-005: restaurant first limited commercial pilot; all other templates and commercial models remain in full scope. Move security/backup/admin minimum into core phases.
## Deferred decisions (resolve before affected work)
Accounting and valuation policies (professional review); cross-organization membership; mixed-template organizations; hardware/framework after physical tests; Android/iOS release scope; hosting/data residency/provider/payment eligibility; license expiry/export/retention; pricing, percentage basis, support, company name; RPO/RTO/SLA; regulated pharmacy scope; tax/invoice rules; pilot acceptance and launch. These deferred decisions remain unapproved. Foundational approval authorizes implementation within the approved scope, not commercial launch.

## Routine engineering decisions for 0.2
- DEC-006: .NET 10 LTS, PostgreSQL 17 (17.12 development image), EF Core 10.0.16, Npgsql provider 10.0.4. Use maintained patch releases; verify restore and security audit before release. Sources: https://dotnet.microsoft.com/en-us/platform/support/policy ; https://www.postgresql.org/support/versioning/ ; https://www.nuget.org/packages/Npgsql.EntityFrameworkCore.PostgreSQL/10.0.4 .
- DEC-007: initial SQL migration applied explicitly by a separate migration role; EF Core maps the schema. No application-time automatic DDL. SQL migration checksums and full lifecycle tooling remain required before tenant migrations.
- DEC-008: local-only foundation, fail startup outside Development; no business or privileged endpoints before authentication/authorization. Local Compose secrets are generated, not committed. Production TLS, secret store, separate admin identity and deployment remain open.

## Approved authentication bundle — 17 December 2026
Founders preferred a free, open-source, self-hosted solution, evaluated Keycloak vs SuperTokens, then approved proceeding with the Keycloak architecture. No paid authentication dependency without explicit technical justification and founder approval; hosting may incur separately approved costs.
- DEC-009: Keycloak self-hosted, Apache 2.0 community distribution.
- DEC-010: no paid authentication dependency without approval.
- DEC-011: dedicated PostgreSQL identity DB, independent of control and tenant databases.
- DEC-012: backend owns authorization and tenant isolation; provider identity alone never grants business access.
- DEC-013: OIDC/OAuth authorization code with PKCE S256 for native applications; server-side web sessions.
- DEC-014: separate business and platform-admin authentication realms; storefront boundary later.
- DEC-015: stable internal account identifiers and verified issuer/subject mapping, never automatic email linking.
- DEC-016: modular provider adapter; no provider coupling in business modules.
- DEC-017: prefer TOTP and recovery codes; no mandatory paid SMS.
- DEC-018: mandatory MFA for platform administration and customer owners; privileged role policies to be verified before access.
- DEC-019: Keycloak has no direct access to control or tenant operational databases.
Routine version decision: Keycloak 26.8.3 (released 15 Dec 2026; https://www.keycloak.org/2026/12/keycloak-2683-released). Development-only container, no production deployment. Cross-organization membership policy remains unresolved. Actual native/mobile/web integrations, enrollment and recovery, internal authorization and production security remain gates.
