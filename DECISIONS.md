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
Accounting and valuation policies (professional review); identity provider and cross-organization membership; mixed-template organizations; hardware/framework after physical tests; Android/iOS release scope; hosting/data residency/provider/payment eligibility; license expiry/export/retention; pricing, percentage basis, support, company name; RPO/RTO/SLA; regulated pharmacy scope; tax/invoice rules; pilot acceptance and launch. These deferred decisions remain unapproved. Foundational approval authorizes implementation within the approved scope, not commercial launch.

## Routine engineering decisions for 0.2
- DEC-006: .NET 10 LTS, PostgreSQL 17 (17.12 development image), EF Core 10.0.16, Npgsql provider 10.0.4. Use maintained patch releases; verify restore and security audit before release. Sources: https://dotnet.microsoft.com/en-us/platform/support/policy ; https://www.postgresql.org/support/versioning/ ; https://www.nuget.org/packages/Npgsql.EntityFrameworkCore.PostgreSQL/10.0.4 .
- DEC-007: initial SQL migration applied explicitly by a separate migration role; EF Core maps the schema. No application-time automatic DDL. SQL migration checksums and full lifecycle tooling remain required before tenant migrations.
- DEC-008: local-only foundation, fail startup outside Development; no business or privileged endpoints before authentication/authorization. Local Compose secrets are generated, not committed. Production TLS, secret store, separate admin identity and deployment remain open.
