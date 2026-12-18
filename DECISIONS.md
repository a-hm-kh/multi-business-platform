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
Accounting and valuation policies (professional review); mixed-template organizations; hardware/framework after physical tests; Android/iOS release scope; hosting/data residency/provider/payment eligibility; license expiry/export/retention; pricing, percentage basis, support, company name; RPO/RTO/SLA; regulated pharmacy scope; tax/invoice rules; pilot acceptance and launch. These deferred decisions remain unapproved. Foundational approval authorizes implementation within the approved scope, not commercial launch.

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
Routine version decision: Keycloak 26.8.3 (released 15 Dec 2026; https://www.keycloak.org/2026/12/keycloak-2683-released). Development-only container, no production deployment. Cross-organization membership prohibited by DEC-020 (see below). Actual native/mobile/web integrations, enrollment and recovery, internal authorization and production security remain gates.

## Approved account, session and security policies — 18 December 2026
Founder approval in the project conversation supersedes all earlier multi-organization and inactivity-timeout proposals.
- DEC-020: each employee/customer-owner account belongs to exactly one organization. A person working for multiple organizations receives separate login identities, credentials, internal account IDs, permissions and sessions. No cross-organization account linking, discovery, visibility or effects from suspension/deletion. Separate operational databases and server-side authorization remain mandatory.
- DEC-021: individual accounts only; no sharing; enrollment through invitation or administrative approval, no unrestricted self-registration. Multiple devices allowed; active sessions visible and individually revocable. Suspension immediately denies access and revokes all active sessions of that account in its organization.
- DEC-022: customer access token lifetime 300 seconds and secure refresh rotation remain approved. The former 12-hour absolute session limit is superseded for operational employee sessions by DEC-026. No idle logout.
- DEC-023: central administration has stronger security; mandatory MFA for platform administrators and customer owners (DEC-018), session visibility/revocation, audit login/logout/revocation and sensitive changes. No inactivity-based logout; precise stricter admin absolute duration and step-up rules remain to be designed without weakening MFA.
- DEC-024: recovery by email or documented authorized administrative process, audited; notifications on password/recovery-data changes; no MFA bypass outside secure documented recovery.
- DEC-025: do not reopen these approved policies absent material security/technical conflict. Routine engineering delegated; founder report identifies only new decisions/actions.
Implementation interpretation: shared infrastructure may host distinct provider subjects, but no shared employee identity or cross-organization membership. Use organization-scoped login naming with unique provider usernames; email is not a linking key and may repeat across independently enrolled accounts. Storefront identities and privileged platform accounts remain separate. Account removal must not destroy financial/audit history; exact retention/deletion workflow remains to be finalized before operational removal. All acceptance tests remain mandatory; approval is not implementation or production acceptance.

## DEC-026 — Revised continuous-operation session policy — 18 December 2026
Founder correction: operations may begin and end at any hour, including uninterrupted 24-hour service and consecutive shifts. For ordinary employee operational sessions, no fixed start/end clock, mandatory 12-hour logout, or inactivity-based logout. Sessions are open-ended at the product-policy level and explicitly terminable by user logout, authorized administrative revocation, account suspension, or loss of valid security credentials. Refresh of short-lived tokens is independent of sales/activity. Preserve individual accounts and organization isolation; consecutive employees must use their own identities. Business shifts, cash-register shifts and application uptime are independent of authentication sessions; no authentication event automatically closes a shift, posts accounting transactions or shuts down the application. Privileged central administration and customer-owner MFA remain mandatory; do not extend the relaxed policy to privileged authentication without a separate approved security design. Keycloak has its own SSO/client session timeouts; the implementation must demonstrate safe continuous operation, renewal and revocation without inventing an unlimited provider-token guarantee. No custom bypass or offline token workaround that survives logout without proven revocation. Any unavoidable security or provider reauthentication behavior must be handled without closing the operational shift and disclosed before acceptance. Existing 12-hour development implementation is superseded and not production-ready; forward migration and tests required. PR #13 is explicitly blocked from merge despite passing CI. Retain its short-token and chronology checks in revised work.

## DEC-027 — Approved security record retention — 18 December 2026
Founder approved docs/LOG_RETENTION.md: logout receipts 90 days; security audit 12 months total (first 90 days online, remainder encrypted restricted archive); no raw credentials or tokens in logs; scoped incident/legal holds; separate financial record retention. Technical denial markers must not be deleted on age alone; require proven safe credential expiry/reissue, delayed-event reconciliation and backup restore safety. No automatic purge until all safety tests and jurisdictional/privacy review pass. This is binding product policy, not a legal minimum or production deletion authorization.
