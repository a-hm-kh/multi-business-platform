# Security and threat model
Trust boundaries: public internet, customer devices, admin devices, API, workers, database, backup storage, release signing. Assume clients are untrusted.
| Threat | Control | Verification |
|---|---|---|
| Tenant escape | trusted membership routing, DB-specific credentials, scoped storage/cache/jobs | adversarial A/B tests |
| Branch bypass | server-side resource/branch authorization | direct API denial tests |
| Admin compromise | MFA, separate audience, least privilege, time-limited support access, reason and reauth | privilege and revocation tests |
| Duplicate or altered sale | idempotency, server totals, transaction constraints | retry/concurrency tests |
| SQLi/XSS/CSRF | parameterized queries, validation, encoding, CSP, CSRF defenses | security tests |
| Credential theft | secure hashing via identity provider, OS credential store, rotation, rate limits | auth tests |
| QR abuse | scoped token/session, throttling, optional staff confirmation pending | replay/abuse tests |
| Backup compromise | encryption, restricted immutable copy, separate credentials | restore and access tests |
| Supply chain | locked deps, scan, signed releases, protected CI | signature failure tests |
| Insider fraud | approval separation, immutable ledger reversals, protected audit | audit/reversal tests |
Secrets in managed secret store, TLS, encryption at rest, no credentials in clients/repo/logs. Audit actor, organization, branch, action, reason, timestamp and correlation ID; restrict access and protect retention. Avoid logging tokens or sensitive payloads. Incident procedure: contain, revoke, preserve evidence, assess affected tenants, restore, notify as legally required. Independent security review required before commercial launch. Some development-only controls are present in source; runtime verification and production review are outstanding.

## 0.2 controls and limitations
Separate bootstrap/migrator/runtime DB identities; runtime has read-only registry privileges and cannot provision. The API has no database write or tenant data endpoint. Database port is not published, the host API is loopback-only, and non-development startup is blocked. Connection string configuration rejects privileged roles and uses bounded timeouts. No real credentials are supplied; local scripts generate three unique secrets. Local `.env` and unencrypted private Docker traffic are for development only; Docker operators can inspect environment variables. Production requires TLS, managed secrets, hardened deployment, identity, authorization, audit, rate limits, secure releases and tenant-specific credentials. No cross-tenant test can pass until actual independent tenant databases exist.

## Binding account and session security policy (DEC-020–025)
Separate employee/owner identities, credentials, permissions and sessions per organization, no cross-organization account linkage or visibility, no shared accounts or unrestricted registration. Multiple devices allowed with view/revoke capabilities. Suspend account and revoke all its sessions atomically; deny access independently of a still-valid provider token. Access token 300 seconds, secure refresh; DEC-026 removes the fixed 12-hour operational employee session limit and inactivity logout including POS. Central admin stronger security and mandatory MFA for admins and organization owners; no undocumented recovery bypass. Email or authorized documented administrative recovery, audit every recovery, notify on password/recovery-data changes. Audit login/logout/revocation and sensitive changes. Implement and verify before production; security controls must not depend solely on provider claims. See REQUIREMENTS.md AUTH-POL-01–10 and TESTING.md.

DEC-026: maintain secure storage/rotation, current server-side authorization, logout/revocation and suspension for open-ended ordinary employee operational sessions. Do not equate perpetual business uptime with an irrevocable token. Provider expiry or security failure must not close a cash shift; MFA/privileged security remain unchanged. Continuous renewal and revocation tests are required.

## DEC-027 approved security record retention
See docs/LOG_RETENTION.md for binding retention classes and acceptance gates. No raw credentials in logs, 90-day logout receipts, 12-month security audit (90 days online then encrypted restricted archive), scoped holds. No age-only deletion of revocation barriers or automatic purge before replay, restore and jurisdictional review. Financial retention remains separate.
