# Test strategy and phase gates
The Phase 1A foundation runtime suite passed (see observed verification below). Full phase-gate scenarios below remain pending.
| Gate | Evidence required |
|---|---|
| Core | two tenants, denied cross-tenant API/storage/job/export requests; branch restrictions; revocation; owner-only branch creation; provisioning retry |
| Ledger | balanced postings, rejected imbalance, closed period, reversal, reports reconcile, FX/rounding approved examples |
| Stock | receipt, sale, return, transfer, waste, count, concurrent sale and valuation reconcile |
| Restaurant | table transfer/merge/split, QR ordering, kitchen routing, recipe deduction, POS print and close |
| Desktop | actual thermal/label printer, Arabic receipt, barcode scanner, scales, low-spec PC, signed update and network retry |
| Admin | MFA, limited support, audit reason, license enforcement, per-tenant restore |
| Mobile | individual sign-in, branch switch, reports, push and permission revocation |
| Retail/supermarket | variants, UOM, weighing, barcode, high-volume checkout |
| Pharmacy | lot/expiry, FEFO, alerts, returns, regulated scope approval |
| E-commerce | checkout, reservation, payment callback replay, shipping, refunds and ledger reconciliation |
| Release | security review, performance/load, restore drill, regression, bilingual UAT, real customer pilot |
Use unit, integration (real PostgreSQL), E2E and adversarial tests. Store command, commit, environment, result and evidence. Define measurable performance/availability targets after pilot load assumptions. Each phase must be runnable, documented, reviewed and regressions passing before next phase.

## Foundation 0.2 verification
- `dotnet test Platform.slnx -c Release`: xUnit tests for missing/invalid DB configuration, privilege identity rejection, bounded timeouts, and error redaction. Written, not run here.
- `python3 scripts/smoke-test.py`: local disposable stack checks health, OpenAPI, template registry, denied SQL write/DDL/maintenance access, migration repeat, DB outage and recovery. Written, not run here. It briefly stops the local DB.
- `.github/workflows/foundation.yml`: restore/build/test and Compose integration suite; CI has not run.
- See `docs/evidence/phase-1-foundation-0.2.txt` for actually executed local checks and blockers. Foundation gate remains OPEN. Runtime tests, security review, tenant isolation, restore rehearsal and other core requirements must pass before moving to the next phase.

## Mandatory progression rule (founder instruction)
Run build, unit, integration, applicable end-to-end/security/regression and recovery checks for each increment/phase; record actual results. A failed or blocked required test keeps the gate open. Fix and rerun before continuing; do not require routine founder approval after a passed gate. Major unresolved decisions and launch approvals remain separate. Static validation and test-source creation are not runtime evidence. See docs/evidence/foundation-recheck.txt.

## CI runner diagnostic — 17 December 2026
- Created isolated branch `ci/foundation-runner-diagnostic` at commit `0dfe83e78414270f186de286f64fdcd27ba424b2`. Added a minimal Ubuntu runner probe with no checkout, dependencies, application code, or credentials. Existing Foundation checks remain unchanged.
- Runner probe run 50047779824 and Foundation run 50047779809 both completed with failure. Both jobs have empty step summaries and log download returns 404 BlobNotFound. No artifacts were available on the earlier run. This strongly suggests a runner/startup or account-level problem, not an observed application test failure; exact cause remains unconfirmed. No runtime tests can be credited.
- Next: inspect run summary annotations in the GitHub UI (owner access), including any Actions billing/quota or account restrictions. Do not incur charges or expose repository publicly. Alternatively use the existing local disposable verification runner on the founders' Windows machine with .NET 10 and Docker. Gate remains OPEN; no new application features started.

## Observed foundation verification — 17 December 2026
GitHub Actions run 50047779809, job 154291642045, commit 0dfe83e78414270f186de286f64fdcd27ba424b2: restore and Release build succeeded with 0 warnings and 0 errors; 10 xUnit tests passed, zero failed/skipped. Compose startup, all six smoke-check groups and disposable cleanup passed. Prior runner failures were caused by billing/startup restrictions, which were bypassed by the owner's change to public visibility. Foundation slice gate passed, not the entire Phase 1 gate. Identity policy PR #2 runs the same regression suite with additional tests; no actual authentication or tenant isolation is verified by policy-only tests.

## Identity access policy verification
Run 50050360533 (job 154294920020), PR #2 head 2e23905242512aa7219a0bedb214ea6d15b3b9a0: Release build succeeded with 0 errors/warnings; 38 unit cases passed, 0 failed/skipped; all six original PostgreSQL/API smoke groups and cleanup passed. Pull request run 50050393303 and post-merge runs 50050975932/50050868947 also concluded success. PR #2 merged. This verifies policy logic and foundation regression, not live login or isolated tenant DB access. Registry migration tests are under draft PR #3, with push/PR runs 50051262623 and 50051273059; full results pending.

## Identity registry verification
PR #3 push 50051262623 and pull request 50051273059 both succeeded. Each: 38 unit tests passed, zero failed/skipped; Release build 0 warnings/errors; seven smoke groups passed including actual PostgreSQL composite membership foreign key, time constraints, inactive defaults, duplicate and referenced membership restrictions, runtime write denial and rollback; cleanup passed. Merged as 2c5f55d70363dc992fb9b832a68a7cfbaf959a6a. This does not verify live login or independent tenant databases. CI maintenance warning remains for Node 20 action versions.

## Keycloak infrastructure verification
PR #4 runs 50054836762 and 50054867222 passed both jobs: 38 unit cases, seven foundation smoke groups, five Keycloak runtime groups (including cleanup). Merged f6ee32375c235e25681d2258d175ac49077114c6. No successful user login or API bearer integration claimed yet. PR #5 adds signed synthetic token middleware tests and keeps all previous runtime checks; results pending.

## Bearer middleware verification
PR #5: push 50056482681 and PR 50056493796 passed; 63 unit/middleware tests (25 new), 0 failed/skipped, 0 build warnings/errors, seven foundation smoke groups and five Keycloak runtime groups. Security audit originally failed on Microsoft.Bcl.Cryptography 10.0.2; pin to 10.0.16 passed restore without suppression. Updated deprecated test host to WebApplication. Merged f4f2879a87a882bf337e3f8bbf1a058e3a34441e. Signed synthetic tokens in middleware tests; actual live token exchange verification started in PR #6, not yet verified.

## Live login initial failure
PR #6 initial runs 50057363358 and 50057398285: build and 63 tests passed; all seven foundation smoke groups passed. Identity infrastructure job failed at fixture browser sign-in before token exchange. Retry d3657026a8e57f3418fc4034bc96ecf562754a07, runs 50058319695 and 50058327250: loopback-only browser cookie policy and redacted diagnostics. No weakening of Keycloak configuration or bearer validation. Await full green runs before merge; no later phase started.

## Live login verification passed
PR #6 runs 50058319695 and 50058327250 both passed: 63 cases, seven foundation smoke groups, actual Keycloak browser-protocol login and authorization code with PKCE, access-token verification against live JWKS, ID/tampered/missing token rejection, default-deny business access, refresh rotation and replay denial, restart and cleanup. Merged 1a2b9cd6ed564273f23473493e61280df96fd6a4. PR #7 adds real PostgreSQL external identity mapping constraint tests; complete CI and resolver functional tests remain pending.

## External identity mapping verification
PR #7 runs 50059308847 and 50059321929 passed 63 cases and all eight foundation smoke groups, including exact issuer/subject PostgreSQL constraints, runtime write denial and rollback; live Keycloak login/refresh/replay and cleanup passed. Merged 802f3622027bc29b8e1165c60882685b3445c957. PR #8 adds a real EF account/session resolver probe against seeded disposable PostgreSQL with synthetic normalized principals, plus binding constraints and fixture cleanup. Its CI remains pending; do not claim live-token-to-session integration or full authorization yet.

## Customer session binding verification
PR #8 runs 50276729660 and 50276738331 passed: 63 cases, no failures or skips, no build warnings/errors, all 11 foundation/EF smoke PASS markers, actual PostgreSQL resolver checks for inactive states, expiry, revocation, exact identity and organization isolation, runtime write denial and fixture cleanup, plus existing live Keycloak checks. Merged fd162a821db3b3e1fe7fff57a2645b8cf9a52df1. PR #9 combines live tokens with internal resolvers in a disposable probe; CI pending. This does not yet verify issuance/revocation writer or actual tenant DB routing.

## Live session integration verification
PR #9 push 50277598535 and PR 50277609470 passed: 63 unit cases, all 11 foundation/EF markers and live Keycloak/ASP.NET Core/EF tests for missing, active, refreshed and revoked session bindings, organization rejection, invalid token and replay rejection and disposable cleanup. Merged b05657357e56ff5bd5994c95831289d5a5f463d9. PR #10 adds PostgreSQL lifecycle functions and rollback tests under scoped writer role; CI pending. No endpoint or full session lifecycle accepted yet.

## Session lifecycle database verification
PR #10 push 50278407039 and PR 50278415743 passed 63 cases, 12 foundation/EF smoke markers including atomic issue/revoke, idempotency, audit and role restrictions, and existing live Keycloak checks. Merged c8c39311a385286435285163c31e0b961d5b7c97. PR #11 adds actual concurrent transaction tests and logout-before-issuance barrier; CI pending. No provider logout event verification or delivery, application writer or production policy approved by these tests.

## Logout barrier verification and approved account policy
PR #11 runs 50279184804 and 50279192297 passed: 63 cases, 14 foundation/EF markers including real concurrent issue/logout, audit, cleanup, and all live Keycloak checks. Merged 1fde0d52e057af84e32f3bc6ee1526c5cd299cc3. PR #12 adds migration 0007 and tests for DEC-020–025, single immutable organization scope, multi-device revocation on suspension and unrelated account unaffected, real distinct provider identities with same contact email, live suspended-token denial. CI pending. No end-to-end twelve-hour authentication deadline or complete account/recovery/MFA/tenant authorization acceptance yet.

## Independent account policy verification
PR #12 runs 50282133268 and 50282142964 passed 63 cases, 15 foundation/EF markers, live distinct same-email provider sign-ins, suspended-token denial, refresh/replay and cleanup. Merged 5fc74be7fc4e34d2814d0204cac7aa84d6db2e2f. Multi-device suspension and independent account unaffected tested in actual PostgreSQL; physical tenant isolation and simultaneous real-user acceptance remain open. PR #13 adds authentication-time and token lifetime boundary tests and live refresh auth_time stability; CI pending.

## PR #13 CI and superseding requirement
Runs 50283214685 and 50283222796 passed all jobs, 82 tests, live five-minute token lifetime and refresh auth_time stability. Not merged because DEC-026 removes the hard 12-hour ordinary operational session limit. Preserve chronology, token-expiry, refresh and revocation regressions; replace obsolete absolute limit acceptance with beyond-12/24-hour operation, long-idle, arbitrary hours, individual shift switching, logout/revocation and suspension checks. No continuous-operation acceptance claimed yet.

## DEC-026 replacement CI
PR #13 closed unmerged. PR #14 final head d6ec57e688f8f9a6487a8044dec805094f2d236b, push 50285721279 and PR 50285728246. Adds open-ended internal session metadata and tests at simulated elapsed times, with finite explicit deadlines, suspension, revocation and prior regressions preserved. Actual Keycloak token lifetime and refresh stability tested in existing gate; actual continuous provider renewal beyond 12/24 hours not yet verified. CI pending.

## Open-ended internal session verification
PR #14 runs 50285721279 and 50285728246 passed 84 cases, zero failures/skips, 15 foundation/EF markers and all live Keycloak checks. Merged 053aaefe186c7d657a028476bb65ab7c0e8d9b25. Elapsed multi-day internal time was simulated; actual Keycloak realm still has its finite settings. PR #15 head ea19c4f464126e516e42bbc2174046e7853d9a7d adds accelerated actual provider expiration, renewal, new sign-in and logout tests. CI pending. No real multi-day operation or shift acceptance yet.

## Provider renewal boundary verification
PR #15 push 50287070431 and PR 50287079832 passed 84 cases, 15 foundation/EF markers, actual accelerated provider expiration, renewal, reauthentication and logout, and cleanup. Merged e6b83406e313bc124dad6c4f263a64e19d38c9bf. PR #16 adds synthetic signed logout-token validation and negative tests; CI pending. Not yet actual Keycloak logout notification acceptance or real 24-hour operation.

PR #16 first unit run 50288594453: 115 passed, 1 failed, 0 skipped. The wrong-event negative fixture failed during JWT generation (IDX11025); fixed fixture only, no security check removed or weakened. Retry final head 6ba799405f681eecf170b13d26a056ac45667e74, push 50288761388; acceptance pending.

PR #16 corrected head 6ba799405f681eecf170b13d26a056ac45667e74: push 50288761388 job 155113286059 and PR 50288768405 job 155113312490 completed successfully. Both report 116/116 tests, no failures or skips, zero build warnings/errors, all 15 foundation/EF smoke markers and successful disposable cleanup. Identity-infrastructure jobs 155113286475 and 155113312278 were still running at this check. Do not merge until both complete successfully.

## Signed logout verification
Corrected PR #16 head 6ba799405f681eecf170b13d26a056ac45667e74 passed both 50288761388 and 50288768405 including all identity jobs. 116 cases, 15 foundation/EF markers, actual Keycloak regressions and cleanup. Merged 8bf15ecfb5658d3adf9012cb4d60d4b2337411c2. PR #17 tests live backchannel delivery and actual validator against discovery keys; CI pending. Internal revocation and durable replay not yet integrated.

## Actual provider backchannel verification
PR #17 runs 50289533646 and 50289539375 passed 116 cases, 15 foundation/EF markers and actual Keycloak backchannel delivery, live signature validation, rejection of tampered/access/ID tokens, refresh denial and disposable cleanup. Merged 88899bd96dd4267224def04a05079c9598ed0628. PR #18 adds durable receipt and atomic targeted logout SQL regression fixture; CI pending. No actual event-to-database acceptance yet.

## Durable provider logout receipt verification
PR #18 runs 50290366295 and 50290373559 passed 116 cases, all 16 foundation/EF markers and actual Keycloak regressions. Merged 81c21f51dc3782d5dfdeb4749062e78d3215bfa8. PR #19 runs 50291355379 and 50291365266 pending; live signature-verified event to dedicated writer, concurrent exact retries, committed receipt/barrier/audit count and live session denial tests. No production callback or delayed-event delivery guarantee yet.

## Live verified logout-to-database acceptance
PR #19 runs 50291355379 and 50291365266 passed 122 cases, 16 foundation/EF markers and actual signed event through scoped writer with four concurrent deliveries plus retry, one receipt/barrier/audit and still-valid token denied after revocation. Merged 9213187d2aa23feb5a40ff3b428f4c9f310e7ffb. DEC-027 approved; purge, archive, holds and restore tests remain pending.

PR #20 head 88bfd738321ce135bd276a06a15b31e3682b3834, runs 50293015321 and 50293024387: builds and unit steps passed; integration pending. Tests added for malformed/oversize requests, validation before persistence, delayed commit acknowledgement, dependency failure and cancellation. Do not merge before both runs complete successfully.

PR #20 runs 50293015321 and 50293024387 passed 143 cases, 16 foundation/EF markers and actual provider regressions; merged a2edfdc63f042ce693ef33df6ee1a611edfbbfc7. PR #21 runs 50293809233 and 50293819104 pending; real HTTP callback, actual database outage and retry tests.

PR #21 initial push 50293809233 and PR 50293819104: 143/143 unit cases, all 16 foundation/EF markers passed. Actual HTTP 503 during stopped DB passed; post-restart active session check failed in both identity jobs. Suspected stale random published loopback port; retry refreshes binding and asserts no receipt and session still active after restart, updates process env and adds redacted HTTP diagnostics. Retry head dd3acb47848177d185700e1959875d447d36bb24, runs 50294444014 and 50294455886. Acceptance pending. No bypass or test deletion.

PR #21 corrected runs 50294444014 and 50294455886 passed 143 cases, 16 foundation/EF markers, live HTTP 503 during stopped DB, recovered active session with no receipt, repeated/concurrent HTTP success after restart, durable receipt and denial after revocation. Merged a8fff0875cd5ed78504c367d7a8f2185e1b3210b. PR #22 runs 50305135191 and 50305144692 pending; tests bounded provider introspection, identity match, failure states and live provider-aware denial before delayed logout receipt. No production route or durable reconciliation scheduler.

PR #22 runs 50305135191 and 50305144692 passed 160 cases, 16 foundation/EF markers and actual provider-aware active/unavailable/inactive-before-callback/local-denied checks; merged dc2f9be4a354e7c011095b93183d312001d7fda2. PR #23 head 88b05680c9aec0d09df9219aab59e37164aeab79, runs 50306431596 and 50306441022 pending. Retention boundary, holds, incomplete proofs, financial record exclusion and synthetic receipt removal/replay isolation. No actual backup restore acceptance or purge.

PR #23 runs 50306431596 and 50306441022 passed 187 cases, 17 foundation/EF markers, synthetic receipt removal/replay and actual Keycloak checks; merged 00193806cea3908a8ebb266ea693fd0081e4a3ef. PR #24 head 6448f74067a763244310670a326732c3c5ef2bb8 runs 50482340145 and 50482344528 pending: real logical backup/restore in quarantined disposable DB, missing receipt refusal, replay of actual committed receipt, reissue denial and unaffected device. No production recovery acceptance or purge.

PR #24 runs 50482340145 and 50482344528 passed 187 cases, 17 foundation/EF markers, actual Keycloak and actual quarantined logical restore, missing committed receipt refusal and successful replay/reissue denial; merged a40cc76df16f12a90c2010f242911562236c14ca. PR #25 head 870eb114e12ad96e4815eb0a86a69985b5b65321 runs 50482900990 and 50482905985 pending; adds targeted revocation, suspension across multiple devices, exact scope and transactional rejection, idempotency and audit checks in restored fixture. No full production restore acceptance.

PR #25 runs 50482900990 and 50482905985 passed 187 cases, 17 foundation/EF markers and live Keycloak/actual PostgreSQL restore including targeted revocation, multi-device suspension, scope rejection, rollback and audit; merged 5f1adbb7accd3d784326194dcb9fff222f0b4b06. PR #26 runs 50483681628 and 50483686031 pending: real source volume removal and separate fresh cluster restore of committed synthetic state, exact row/timestamp comparison, runtime quarantine and actual restored SQL denial. Existing actual services remain tested in CI, but simulated 72h and accelerated provider timeout are not real-duration acceptance. No production or real customer-data tests authorized.

PR #26 runs 50483681628 and 50483686031 passed 187 cases, all 17 foundation/EF markers, actual Keycloak, actual source container/volume removal, independent PostgreSQL restore with exact rows and timestamps, security denial and quarantine; merged b0fa88d86c75102f240cd6ff9430895403a2a78a. PR #27 runs 50484742756 and 50484750255 pending; encrypted real dump, deliberate authenticated envelope rejection for tampering/truncation/wrong or missing key with no plaintext output, and restore after source loss. No production recovery acceptance.

## DEC-028 acceptance criteria — 21 December 2026
The former open-ended and role-dependent duration expectations are superseded by explicit founder approval. Verify exact 12-hour boundary from signed original auth_time, including fresh tokens issued shortly before the deadline, refresh stability, 5-minute access token lifetime, no idle-only expiration within the cap, new interactive login after expiry, rotation/reuse rejection, immutable deadline, mismatched/future/unknown original time denial, historical session migration, both realm configurations, cross-organization scope, suspension/revocation, MFA and recovery/restore regressions. Use deterministic boundary tests and actual disposable provider/DB integration; accelerated provider lifetime is not literal 12-hour endurance. Phase 1B completion branch CI pending; no claim of production acceptance.

## PR #61 checkpoint — 21 December 2026
Exact head eb7bdbad7e11b0608ab41b6b02ca69392a12d077, CI 50686856104 / 50686850947: both jobs completed successfully. Logs reviewed: 218 passed, 0 failed/skipped; 33 Foundation/EF PASS markers; zero build warnings/errors; actual Keycloak administrative MFA, provider minimum assurance, rotation with stable original auth_time, and low-assurance/cross-realm denial. Migration 0028 adds required SQL negative cases for absent or mismatched original auth_time on management operations, retaining all prior positive and scope/denial cases. Updated CI required; no new result claimed. Full Phase 1B remains open.

Exact head 9882669de7c62347f425e003ec657e735d3246d4: CI 50688391781 and 50688398186 passed; logs reviewed, 218 unit cases, 33 smoke markers, no failures/skips or build warnings/errors, actual provider and database regression. Migration 0029 and rollback/live tests submitted for separate administrator grants and sessions, exact original-auth deadline, revocation/no replay and audit. New CI pending; no administrative operational access or production acceptance.

Exact head f13d7acb8200bf532d387190ff7aa4f3432d34b7: CI 50690342200 and 50690349055 passed; logs verified 218 unit cases, 34 smoke markers, actual PostgreSQL/Keycloak independent admin session and MFA acceptance. Submitted admin-specific introspection and actual logout-before-local-revocation probe, simulated transport outage, and exact original-auth/MFA negative unit cases. New CI pending; no operational authorization or production acceptance.

Exact head 29c28c6aeb2bd71d6ae0363fd3b887fae7e74ce9: both CI runs 50691607478 and 50691612629 passed. Reviewed 224 unit tests, 34 smoke markers, no failed/skipped unit cases or build warnings/errors; actual admin introspection, provider logout and local revocation; outage simulation. Migration 0030 submitted for strict post-reactivation auth_time barrier, legacy fail-closed and SQL/live old-unseen-session negative evidence; fresh post-reactivation positive SQL-only. New CI pending.

Exact head ce50887767d983b59ee9b2e21214c95fa30e2ad5: CI 50692618065 and 50692626671 passed, 224 unit cases, 35 smoke markers, no failures/skips or build warnings/errors, migration 0030 and real old-token denial. Submitted actual second MFA login after reactivation in the same disposable DB, old-token denial before/after, exact session/audit/deadline checks and provider logout of fresh session. New CI pending.

Exact head 0914e7788a46b8dd080a04b6b317649786e70eb9: CI 50694007497 and 50694012998 passed, 224 unit cases, 35 smoke markers, actual fresh post-reactivation MFA login with old-token denial and exact DB evidence. Migration 0031 submitted with admin-specific signed event validation/writer, SQL replay and pre-issuance denial tests, separate ACLs; actual admin backchannel delivery and populated restore not yet tested. New CI pending.

Exact head a18fc1001ab2d755b3de8a9fb1a23dbd337fba92: run 50694893107 passed, 232 unit cases, 36 smoke markers, actual PostgreSQL and Keycloak; duplicate 50694899421 completed/success at final review. Submitted actual signed admin logout capture and callback with independent credentials, real DB outage/restart/concurrent replay, durable receipt/barrier/audit and customer isolation. New CI pending.

Exact head 8b2352ae75f3ccf06e3cd88423aa6c704647416c: both 50695678205 and 50695683233 failed after signed admin logout/outage/restart/replay markers passed, at final fixture client disable. Build-and-test passed 232 unit cases and 36 smoke markers, no warnings/errors. Cleanup correction reacquires master-realm fixture access, validates the exact client, disables and verifies by readback; HTTP status diagnostics added. Suspected token expiry not confirmed. New CI pending.

Exact head 61a3a6493e974dff9a7c899ca07a7b8c7ba96289: both 50697185391 and 50697190076 passed, 232 unit tests, 36 smoke markers, actual signed admin logout/outage/restart/replay, disabled readback and provider restart. Migration 0032 submitted for admin own-session list and scoped revocation with exact actor audit and dedicated capability, rollback SQL and unit tests. Actual multi-device management live probe remains required. New CI pending.

Exact head d629c1d855d9559a738677069bf8aeb4161825a2: both 50698613859 and 50698618956 passed, 235 unit tests, 37 smoke markers, actual PostgreSQL and Keycloak. Migration 0032 SQL acceptance verified. Submitted real dual MFA browser session management integration in one disposable DB, targeted local revocation of still-live provider token, exact audit and independent surviving device, no customer effects. Simulated transport outage and browser sessions, not physical devices or upstream targeted logout. New CI pending.

Exact head 39a0aa6c7f729f391d713a8b6c202db150d656ae: both 50699604787 and 50699612397 passed, 235 unit tests, 37 smoke markers, 152 identity PASS markers; actual dual MFA browser session management, exact audit and independent surviving device. Migration 0033 submitted: durable per-session revocation obligation, exact signed receipt reconciliation, rollback SQL and actual targeted provider session termination fixture with refresh denial. Uses disposable master bootstrap for provider mutation only, not a production worker. New CI pending.

Exact head 591d40f573435eab9473bc54e6afd7f3d4d5fcaa: both 50700890248 and 50700893939 passed, 235 unit tests, 38 smoke markers and 155 identity PASS markers; actual targeted upstream logout/refresh denial and exact signed receipt reconciliation. Migration 0034 submitted for owner-specific MFA issuance and owner-aware resolution, old session denial, dedicated ACL, ordinary isolation, original 12-hour bound. Actual owner password+OTP login/refresh and provider negative tests remain required. New CI pending.

Exact head e513246a70d636e8b4af2a2fef9195e462b55375: both 50702058284 and 50702063018 passed, 245 unit tests, 39 smoke markers, 155 live identity PASS markers, no build warnings/errors. Submitted real owner password-only and fresh MFA browser sign-in, exact scoped issuance, rotating refresh, provider logout and fixture local revocation tests with separate DB credential. Owner provider-side mandatory flow and actual native client acceptance remain open. New CI pending.

Exact head 82f55a4dd7e0b94cdd805173eeb0e51944b9ccce: CI 50779118254 passed, 245 unit tests, 39 Foundation/EF markers and 163 live identity PASS markers, including real owner MFA sign-in and refresh. Migration 0035 recovery/notice SQL tests submitted; pending provider recovery integration, actual recipient proof and mail delivery. No test claim before new CI completes.

Native shared coordinator unit and live Keycloak refresh tests submitted in accelerated batch; simulated clock to enter refresh margin, actual provider request/signature validation and existing owner local session checks. Native UI/OS integration remains open. New CI pending.

Exact head 270b50220e4253f0abc969dba98669897a024c3b: both 50781551123 and 50781539637 passed, 255 unit cases, 40 smoke markers, 164 actual integration PASS markers; actual native Keycloak refresh and recovery/notice schema verified. Submitted actual SMTP supervised handoff and durable notification worker refusal/lease retry/acceptance test. Local capture mailbox only, trusted fixture contact/event and simulated lease expiry; no actual external mailbox or human identity proof. New CI pending.

Submitted actual Keycloak recovery action-email dispatch with dedicated worker and fixture client, exact profile/credential checks, one-shot claim, captured mail and no replay. Scoped actor/contact setup is trusted fixture SQL, not live actor or actual human identity. Full link redemption, credential transition and fresh-login completion still required. New CI pending.

Intermediate SMTP head dfa30d8e1e18589b08d4f53222e96c718a7a5923: both runs 50783583402/50783572231 passed. Recovery-dispatch head c0b3bd94fb0e7adbb17af3e40ca78ceb7ba5e4d2: build passed 267/40; live job 156717365440 failed HTTP 401 during fixture profile setup before recovery dispatch. Actual SMTP handoff marker passed. Fresh bootstrap acquisition added at setup boundary; suspected expiry, no lifetime changes. Re-run pending.

Migration 0036 and completion adapter submitted with same-UUID password update timestamp regression; no credential timestamp synthesized for old records. Actual provider readback/live target token and full link redemption not yet verified.

Full actual recovery link redemption and fresh-login acceptance submitted with real Keycloak, HTTP middleware, PostgreSQL and SMTP; operator/contact evidence seeded and fixture-only, ordinary account only. New CI pending.

Bootstrap fix and 0036 schema accepted by both CI runs for each exact head; 267 unit cases and 40 smoke markers. Job 156721315403 confirms 169 live markers including actual recovery email and SMTP failure/retry. Submitted 0037 scoped recovery start preflight/commit boundary, separate runtime and regression tests; full redemption head live runs still pending. No new test pass claim for 0037.

Full redemption head 7502e7fb923e263096568f2f6702038b9e67f5b6 failed both live jobs at /wrong-org HTTP 200 expected 403 before redemption. Explicit async route result delegates added; unchanged negative expectations and exact state assertions retained. CI pending.

Submitted privileged recovery SQL regression for both owner/admin, including explicit false/null MFA denial, reauthentication cutoff and exact deadline. Not actual provider recovery; new CI pending.

Submitted 0038 administrator revocation lease and actual dedicated provider termination worker, distinct absence vs signed callback evidence, unit failure-path tests and actual multi-device fixture. Provider role remains disposable only. New CI pending.

Both ed5e50 live jobs passed pending and complete recovery stages after explicit HTTP result fix, failed fresh ordinary issuance (403). Recovery fixture lacked required activated enrollment/reservation, now seeded synthetic historical evidence with separate revoked approver session; no application authorization relaxed. 7a6c5ee build verified 271/41 including privileged SQL. New CI pending.

Exact head 9da79c31c7e85902cca56b43d9dec312261dd269: both workflows failed; SQL late callback and actual reconciliation worker. Split callback/readback statements and add sanitized diagnostics; actual provider failure cause not confirmed. New CI pending.

Exact head 0143ee304dfcf66b39948bc354a9ed8a077d0171 build job 156762960059 passed 278/42 including late callback readback; live runs pending at preparation. Submitted 0039 expired enablement lease and periodic disabled readback prerequisite, with scope/ACL/lease/recheck SQL and credential unit tests. Actual provider execution not yet tested. New CI pending.

Both 0143ee live jobs failed at invalid-target before provider request; both builds passed 278/42. Both 87c8509900ec3e78216c7b996cc6cf969f3c5976 builds passed 282/43 including expired enablement SQL. Submitted opaque SID compatibility and path safety regression, with distinct input diagnostic stages. New CI pending.

Submitted 0040 pre-staging abandoned reservation observation worker with negative scope/lease and delayed-create/no-adoption SQL regression, runtime credential tests and restore snapshot coverage. No live provider acceptance yet; new CI pending.

Exact 524833c530e353261a208029411c79cec622ab3c builds passed 289/44, zero failed/skipped unit cases or build warnings/errors; migration 0040 SQL passed. Submitted actual Keycloak abandoned-reservation read-only worker fixture with restart, three observations and separate simulated delayed provider create followed by recheck; new live CI pending.

Verified both 2b807964 workflows (286/43/174) and both 524833c workflows (289/44/174), including actual administrator reconciliation and complete ordinary recovery with fresh session. Both aa33070b2d0a55ee99a52df2884da6807cac2b16 builds passed 289/44; its added live acceptance still running. Submitted development-only separate bounded maintenance runner and command opt-in tests, actual one-shot command in abandoned fixture; new CI pending.

Exact c2fe719725c874e75fd4096786bd945c10de24bd builds passed 301/44; live pending at preparation. Both aa33070b runs passed 289/44/176. Submitted 0041 exact-realm one-shot queue claim and actual recovery maintenance CLI integration with no caller ID, no redispatch and dedicated ACL. New CI pending.

Verified both c2fe719 workflows (301/44/177); 8700b257 run 50802785728 passed 301/45/178 and second build passed 301/45. Submitted 0042 automatic suspension lease/ACL/legacy bypass regression and actual provider disable through separate maintenance process after outage/restart. New CI pending.

24 December: exact e3d72250e9c6b3d7d7a92d755be4cab2cd89d658 both runs verified 305/46/180. Submitted actual owner recovery including prior MFA issuance and revocation, provider action link, missing MFA denial, ordinary issuance denial, new fresh MFA session and exact deadline/notices. Synthetic recovery operator/contact seed remains. New CI pending.

24 December: 8769c86b5da882e6f4a8d1aba835d80dcf8f6ea7 both builds verified 305/46; owner live pending at preparation. Submitted actual separate admin recovery target and independent MFA operator, verified HTTP start, scoped grants, SMTP redemption, old password denial, minimum MFA and fresh session/audit checks; new CI pending.

24 December: owner recovery exact 8769c86b both runs successful, 305/46/191 on inspected run. Both 15ba18d161951221b6be9b24ee8b28657e24196a builds passed; 51492609599 live failed Docker Hub HTTP 403 before startup and failed jobs retried. Submitted actual expired-enable compensation test (unexpired no-op, real provider failure, durable lease, restart, exact disabled readback, delayed enablement recheck, no local activation). Prior enrollment and simulated clocks are fixture-only. New CI pending.

24 December: run 51492616091 verified actual central administrator recovery (live job 159131876355); retry pending. Both 50f14498f26f839bf02f69c8798348ec30ccffa2 builds passed 305/46, live pending. Submitted 0043 preapproved initial contact challenge, same-session/MFA/expiry/lease-free one-shot delivery and confirmation SQL, adapter and role separation tests. No live proof yet; new CI pending.

24 December: both 1bdc240c46b65cf9bc992273c50e5a409f4a0b3d build jobs 159138463537/159138430601 failed compilation in InitialSecurityContactTests.cs (unescaped CR/LF in the deliberately invalid email string). Corrected literal without removing the injection-denial test. Both 15ba18d administrator recovery runs now passed, including retry 51492609599; 201 live markers each. Expired enablement run 51493560083 passed 305/46/202; second run still pending. New CI pending; no merge.

Submitted actual initial contact proof SMTP/signed bearer fixture with separate recipient mailbox read and private stdin code, independently bound sessions, wrong code/same-email cross-subject rejection, actual SMTP refusal and no replay. CI pending. No human identity proof or production route.

24 December: 553d3e6c2f4546701d1b30b07407a518bbada587 builds 309/47 with no failures, skips, warnings or errors; live pending. Submitted 0044 approval capability rollback tests and read-only provider contact reader unit tests. Explicit scoped approval role, current admin session, no self-approval/replacement, no direct contact verification. New CI pending.

28 December: both b03105c193c355a5845e5ed115a37bcb2d70a782 workflows verified 317/48/208, both 553d3e6 workflows 309/47/208. Submitted actual initial contact approval and SMTP workflow replacing synthetic candidate rows with real administrator MFA session and provider read-only adapter. Explicit fixture scope grants remain synthetic; no production roles. New CI pending.

28 December: submitted 0045 provider security event receipt, exact replay/conflict and isolated revocation/audit/notice SQL tests, bounded reader HTTP tests and dedicated ingestor role tests. Actual provider events and completeness not yet verified. New CI pending.

28 December: 5b691d7311e5dac9ce63ee42d05c0a4461b6f25b both builds 330/49, zero failed/skipped unit cases or compiler warnings/errors. Submitted actual Keycloak password action and view-events ingestion, exact receipt/restart/replay, session isolation and SMTP notice. No claim of live success or history completeness; new CI pending.

28 December: both 16474beb4ecac8d8073b102e2a5a31b66bfc10bb builds verified 330/49, no failed/skipped unit cases or warnings/errors. Live jobs still running at inspection. Submitted explicit development event maintenance with one scan per cycle, fixed status counts, nonzero pending/overflow, cancellation tests and real CLI fixture. New CI pending, no completeness claim.

28 December: both 76d36a7f workflows verified 317/48/211; both a456e1958bcb88ee8a505f64977446baebea5d2f builds 341/49 with zero failed/skipped unit cases or compiler warnings/errors. Submitted bounded overlapping provider event paging (500 rows maximum, reject detectable movement/conflict/overflow and later HTTP failure); nine new unit cases. Actual multi-page provider test and completeness not established. New CI pending.

28 December: founder approved functional package cadence. Exact 16474beb/a456e195 live receipt failures Pending|0|1; both earlier 76d36a7f/5b691d73 full runs passed. Added fixed SQLSTATE/receipt-stage diagnosis and reusable exact provider-aware customer eligibility including second local read and cutoff, focused tests and existing live hosts. New CI pending. Track required acceptance in docs/PHASE_1B_ACCEPTANCE.md; no skipped or waived gates.

28 December: verified 359/49 on both b07a2646b058bc8ba11da2fe16a368f0358334b6 builds; live pending. Existing actual security-event workflow now runs earlier in full regression with separate synthetic provider target, restores SMTP settings and retains all acceptance checks. No added duplicate gate or weakened assertion. New CI pending.

28 December — Both b07a2646 live jobs 161393230076/161393206309 completed with the same fixed diagnostic: Pending|0|1, stage database-open-unavailable, before any SQL receipt command; actual provider event read and its shape checks had passed. Thus the previously suspected SQL receipt rejection is not the observed failure. The underlying TCP/timeout/configuration reason remains unconfirmed. Added bounded retry exclusively for transient connection-open failures (three attempts, ten-second per-attempt connection timeout, 250ms and 1s backoff), no retry after any receipt command, no retry for permanent authentication errors or cancellation, more precise sanitized failure classification, and read-only control DB state precondition in existing live gate. Four focused tests cover recovery, bound, permanent auth failure and cancellation. Original actual event success, audit/replay and full regression assertions remain mandatory. Prior reordering commit 599134aacd22f08d01bee657ea031745203186a0 is queued; no new policy, privileges or merge. New candidate CI pending.

28 December — Both reordered-gate runs 52193098606/52193092954 failed at line 152 in scripts/provider_security_event_fixture.py, as confirmed by exact raw traceback (jobs 161397204088/161397185636). That line is the SECOND ingest, after successful actual first receipt, exact audit/notice/revocation checks, PostgreSQL restart and durable receipt readback. Earlier reports incorrectly described first receipt as failing. The live event and first transaction had passed. The fixture reused pre-restart ephemeral published port for dedicated Npgsql connections, unlike the existing reservation fixture which re-resolves the port after restart. Fixed that concrete fixture defect: stop/up with health wait, re-resolve and validate loopback port, refresh all three dedicated connection strings, retaining the same database volume, original roles/passwords and exact receipt/replay assertions. Port reassignment itself was not logged on old runs, so causal confirmation still requires passing CI. Added a fixed marker before restart to distinguish the two stages. Both e23448250134ca2c70a8a5d3681d81a33da1a3f1 builds 161397941859/161397957750 verified 363 unit cases and 49 Foundation/EF markers, zero failed/skipped unit cases or compiler errors/warnings. Its live jobs were still running at inspection. No production permissions, timeout policy or mandatory test removed; no merge.

28 December — Both exact-head eac3261c8f8a7534ab2602ffe8a6277bcfbc0633 workflows 52193767367/52193761521 passed 363 unit cases, 49 Foundation/EF markers and 217 live markers; zero failed/skipped unit cases or build warnings/errors. Reviewed live jobs 161399339577/161399320471: actual password receipt, restart endpoint refresh, replay, one notice, isolated sessions and entire previous identity regression passed. The former blocker is closed. Submitted one grouped reconciliation candidate in response to the founder's request: administrative user events through a separate read-only mode (exact realm/event/target, conservative profile-change notice to original verified contact; exact reset-password kind), actual administrative email/password mutation and replay/SMTP assertions in the existing live fixture, 0046 explicit durable incident quarantine for an exact issuer with atomic revocation and denial of new session issuance, no automatic release, dedicated one-shot development incident capability, restricted temporal recovery-candidate view (never suppress receipt/revocation), SQL/HTTP regressions and full CI. Missing history cannot be disproved by offset scans; production exposure remains blocked until operational detection, independent gap reconciliation and release proof, actual user-initiated UPDATE_EMAIL and additional relevant administrative operations are verified. Explicit gap invocation is operator-only (no deployed grant); it is not an automatic missing-event detector. No change to session policy, production deployment, merge or new cost. New exact-head CI pending.
