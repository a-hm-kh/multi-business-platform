# Changelog
## 0.2.0 — first coded foundation increment
Recorded explicit founder approval. Initialized Git history; authored ASP.NET Core API, EF Core control registry mapping, first SQL migration, development role separation, local Compose and health/OpenAPI routes. Added generated-secret tooling, unit and smoke tests, CI and bilingual operating instructions. No runtime build or database test verified; milestone remains open. No production launch.
## 0.1 — design baseline
Created documentation and source traceability register. Recorded founder development model and delegated routine decisions. Proposed architecture and phase gates. No application code or runtime tests.

## 0.2 — verification tooling follow-up
- Reattempted foundation runtime checks; blocked by unavailable executables and failed SDK retrieval.
- Added disposable verification runner and Windows launcher. No application functionality changed; foundation gate remains open.

## GitHub handoff preparation (0.2 foundation)
- Added `AGENTS.md` for project continuity and enabled manual dispatch of the existing foundation checks.
- No application behavior changed; runtime gate remains open. Remote publication and CI execution are not verified.

## GitHub migration (0.2 foundation)
- Imported the complete verified 45-file source snapshot into the private remote, plus the original Git history bundle. Original local commit ancestry is archived, not rewritten onto main.
- Initial Foundation checks and retry both failed; logs unavailable from GitHub (404 BlobNotFound). No runtime gate pass or application functionality changes.

## Identity access policy — 17 December 2026
- Phase 1A verified; PR #2 merged after 38 passing unit cases and successful PostgreSQL/API regression suite.
- Added provider-neutral customer organization eligibility checks; no authentication provider or login endpoint yet.
- Identity registry migration and database constraint tests proposed in PR #3; not merged while verification is pending.

## Keycloak and bearer authentication — 17 December 2026
- PR #4: verified and merged isolated self-hosted Keycloak infrastructure, PostgreSQL, OIDC discovery, realm separation and PKCE restrictions.
- PR #5: verified and merged JWT bearer adapter and default-deny policies. 63 tests passed; pinned corrected cryptography dependency and upgraded test host without suppressing checks.
- PR #6: live fixture login and token verification in progress; application login UI, internal account binding, MFA, branch/tenant authorization remain pending.

## Live identity and external account mapping — 18 December 2026
- PR #6: verified and merged real Keycloak authorization-code login, live bearer validation and refresh/code replay rejection.
- PR #7: verified and merged external identity registry and read-only account mapping, 63 cases and eight foundation smoke groups passed.
- PR #8: customer session binding and real PostgreSQL resolver integration tests submitted; pending CI. No operational authentication endpoint or production deployment.

## Customer session binding — 18 December 2026
- PR #8: merged after all CI checks passed; verified actual read-only account/session resolution, expiry/revocation and organization consistency in PostgreSQL.
- PR #9: live token-to-internal-session integration checks submitted; verification pending. No new operational endpoint, session writer, or paid dependency.

## Live internal session integration — 18 December 2026
- PR #9: merged after all CI checks passed; verified real Keycloak access tokens through actual ASP.NET Core middleware and PostgreSQL account/session resolvers, including denial after internal revocation.
- PR #10: scoped atomic session lifecycle database functions and audit submitted; CI pending. No new login role, operational endpoint or paid dependency.

## Session lifecycle database capability — 18 December 2026
- PR #10: merged after all CI checks passed; verified atomic issue/revoke, audit and separate scoped database capability.
- PR #11: logout-before-issuance barrier and concurrent transaction checks submitted; verification pending. No new application writer or paid dependency.

## Approved organization account and session policy — 18 December 2026
- PR #11: verified concurrent issuance/logout and logout barrier; merged after both CI runs passed.
- Founder decisions DEC-020–025 and binding AUTH-POL-01–10 requirements recorded on main; architecture, ERD, API, security and identity docs aligned.
- PR #12: single-organization account scope, twelve-hour internal session ceiling, atomic suspension/revocation, realm configuration and new tests submitted. Verification pending. No new operational endpoint or paid dependency.

## Independent account security — 18 December 2026
- PR #12: verified and merged immutable organization accounts, independent provider logins, atomic multi-device suspension, audit and session policy settings.
- PR #13: strict signed authentication-time and token lifetime checks, deterministic boundary and live refresh tests submitted; CI pending. No new business endpoint or paid dependency.

## DEC-026 — continuous operational sessions
- Founder superseded the 12-hour operational employee session cap; unrestricted start/end times, 24-hour business operation, no idle logout.
- PR #13 CI passed but marked superseded and not merged. Revised session schema/provider renewal and acceptance tests pending.

## DEC-026 implementation increment
- PR #13 closed without merge; obsolete hard deadline rejected despite green CI.
- PR #14 implements open-ended internal session metadata with existing finite deadlines preserved and strict short-token checks. CI pending. Provider settings unchanged; no operational writer or paid service.

## Open-ended internal session verification — 18 December 2026
- PR #14: verified and merged open-ended session metadata and short-token checks, 84 tests and 15 foundation/EF markers.
- PR #15: actual provider timeout and renewal tests in a disposable realm submitted; CI pending. No production client or configuration change.

## Provider renewal boundary — 18 December 2026
- PR #15: actual accelerated Keycloak renewal, expiry, fresh login and logout checks verified and merged.
- PR #16: dedicated signed logout token validation and negative tests submitted; CI pending. No new endpoint, writer, or paid dependency.

## Signed provider logout validation — 18 December 2026
- PR #16: corrected synthetic fixture, all 116 cases and full integration gates passed; merged.
- PR #17: actual backchannel event delivery and live discovery-key compatibility tests submitted; CI pending. No production callback or writer.

## Actual provider backchannel logout — 18 December 2026
- PR #17: actual signed Keycloak logout event validated against live keys; all CI gates passed; merged.
- PR #18: durable receipt and atomic targeted revocation capability submitted; CI pending. No production callback or writer login.

## Durable logout receipts — 18 December 2026
- PR #18: all tests passed; merged durable receipt and atomic targeted revocation.
- PR #19: verified event-to-database adapter and concurrent delivery tests submitted; CI pending.
- Proposed security log retention documented separately; no purge or deployment enabled.

## Verified logout integration and retention approval
- PR #19: all CI gates passed; merged actual event-to-database revocation and concurrent retry.
- DEC-027: founder approved security retention policy. Automatic deletion remains disabled pending safety and privacy acceptance.

- PR #20: bounded logout callback processor and post-commit acknowledgement contract submitted; integration pending. Four ordered acceptance gates recorded in docs/AUTH_NEXT_GATES.md.

- PR #20: bounded callback contract verified and merged.
- PR #21: loopback HTTP callback and real DB outage/retry tests submitted; CI pending.

- PR #21: corrected recovery fixture; all CI gates passed, live HTTP outage/retry merged.
- PR #22: bounded provider state check and test-only local/provider eligibility before delayed event receipt; CI pending. No production route or paid dependency.

- PR #22: provider-aware fail-closed eligibility before delayed logout receipt verified in live fixture; merged.
- PR #23: DEC-027 read-only retention assessment and rollback-only receipt history isolation tests submitted; CI pending. No deletion job or backup restore acceptance.

- PR #23: verified DEC-027 retention assessment and receipt history isolation; merged.
- PR #24: actual quarantined logical restore and committed receipt replay tests submitted; CI pending. No production recovery or deletion enabled.

- PR #24: actual quarantined logical restore and receipt replay verified and merged.
- PR #25: administrative revocation and multi-device suspension replay in restored database submitted; CI pending. No production recovery, deletion or new paid dependency.

- PR #25: actual restore of targeted revocation and multi-device suspension verified and merged.
- PR #26: independent cluster recovery after disposable source volume loss submitted; CI pending. No production restore or purge.

- PR #26: verified independent PostgreSQL recovery after actual disposable source loss; merged.
- PR #27: authenticated encrypted backup recovery and negative integrity checks submitted; CI pending. No production format or key management enabled.

## Phase 1B — maintenance execution (21 December 2026, draft)
- Both 524833c exact-head workflows passed (289 unit, 44 smoke, 174 live markers); actual administrator reconciliation and ordinary recovery fresh-login acceptance verified.
- Added separate opt-in development maintenance process for four leased workers, bounded polling and CLI regression tests. No production service or authorization changes; new CI pending.

- Added migration 0041 and automatic realm-scoped recovery dispatch selection for the separate development maintenance process. Pending uncertain cases are not resent. Actual recovery fixture now invokes the process without a case ID; acceptance pending.

- Added migration 0042 and leased automatic suspension reconciliation with isolated credentials, outage/restart retry and no caller-selected request. Development-only; new acceptance pending.

- 24 December: extended actual recovery fixture to organization owner, with prior MFA session, real action-link redemption, password-only denial and fresh MFA issuance. New tests pending; no production enablement.

- Added disposable actual central administrator recovery acceptance through a separate MFA operator and verified start, recovery dispatch/completion and fresh session issuance. No production authorization; new CI pending.

- Verified owner recovery with real MFA and exact fresh-session deadline in disposable CI. Submitted real expired-enablement compensation acceptance; no production change.

- Added initial recovery contact proof prerequisite (0043): preapproved destination, one-shot SMTP challenge, exact fresh local session and required MFA; no contact replacement or production route. New tests pending.

- Submitted live initial contact proof acceptance with actual SMTP, exact signed session and independent same-email subject isolation; candidate approval remains fixture-only.

- Added separate development-only initial contact approval boundary (0044) with explicit scoped grant, actor-session evidence, exact provider profile readback and replay isolation. No production authorization; live acceptance pending.

- Verified 0044 database and adapter tests and live SMTP proof (317/48/208). Submitted actual administrator contact approval and mailbox confirmation integration; new CI pending.

- Added bounded development provider security event reader and durable atomic receipt prerequisite (0045) for password/email changes. No production exposure, no completeness assertion; CI pending.

- Verified 0045 unit/database tests (330/49); submitted actual provider password event, view-events-only reader, replay after restart and SMTP notice acceptance. Live CI pending.

- Added opt-in bounded development event maintenance execution, one observation per cycle with pending/overflow status and no leased-queue drain or production startup. Latest prior builds 330/49; live acceptance pending.

- Verified actual scoped administrator contact approval and SMTP possession in both disposable CI runs (317/48/211). Expanded bounded event read to five overlapping pages (500 rows); strict boundary/overflow checks and unit regressions submitted. No completeness claim or production enablement.

- Founder-approved functional-package execution and explicit acceptance ledger; consolidated provider-bound customer eligibility, exact MFA/original-auth checks and sanitized actual event failure diagnostics. New regression pending; no production enablement or merge.

- Reordered existing actual event acceptance to surface the known receipt blocker earlier in the full regression, with independent disposable identity and SMTP restoration; no product-policy change or test removal. Prior builds verified 359/49; root cause and live acceptance pending.

- Actual provider-event failure localized to opening the dedicated database connection, before SQL. Added bounded transient connection-open retry and fixed diagnostic classifications, not receipt-command retry. Root cause and exact-head integration acceptance remain pending.

- Corrected disposable security-event restart connection handling: rediscover ephemeral loopback endpoint and update all scoped credentials' connection strings. Both older traces show first receipt committed and second ingest after restart failing; no acceptance assertion weakened. Full replay CI pending.

- Verified both previous full workflows (363/49/217). Submitted grouped event reconciliation candidate: administrative user event reader, conservative notices, durable issuer gap quarantine and non-authorizing recovery correlation view, real admin mutation tests and rollback gate. Full regression pending; no operational completeness claim.

- Added grouped 0047 identity integration coding candidate, guarded gap handling, owner MFA policy and bound recipient mail adapters, native interactive code flow; full implementation and tests not complete. Founder-directed deferred regression; no acceptance claim.

Additional combined coding changes before publishing: owner SQL issuance and read-model resolution require exact provider-policy observation and auth strictly after it; revoke historical owner sessions without evidence; local activation requires the bound confirmed/delivered recipient channel. Added shared NativeOidcTokenVerifier using existing IdentityModel dependency family (explicit 8.19.2 free package reference), exact fixed discovery/JWKS, verified signatures, nonce, subject/session, original auth and lifetime. Existing owner/activation fixtures must be updated for stronger evidence during consolidated test stage; no test expectation weakened. Current code has not been built or executed. Full enrollment/recovery/provider drift wiring, independent missing-history evidence/release and integrated acceptance remain unfinished. No production service or merge.
