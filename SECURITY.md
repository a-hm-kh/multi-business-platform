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
