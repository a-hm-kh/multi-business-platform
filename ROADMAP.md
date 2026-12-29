# Roadmap — founder-approved delivery priority, 19 December 2026

**Planning revision only.** Founder approved the product-first prioritization after PR #38. This changes sequence and stopping criteria for research increments, not the approved architecture, commercial scope, security requirements or release gates. The original specification, all 572 source entries and DEC-001–027 remain binding. Historical plan is retained below.

## Delivery policy
- Finish the minimum *complete* security and isolation gates needed for each operational slice; develop and test in disposable environments with synthetic data. Do not equate an isolated fixture with an integrated or production-ready feature.
- Stop adding speculative recovery/key-management fixture variants once they no longer unblock the next operational slice. Track all unresolved acceptance criteria explicitly; fix any critical regression or prerequisite failure before advancing. No security bypass, no weakened tests, no purge, no actual customer data or deployment merely to accelerate delivery.
- Keep phases small, ordered and testable. Run the existing full CI and new applicable tests, review logs, merge the verified exact head, then advance. A failed, missing or skipped mandatory gate is not a pass. Before implementing a module, map its source requirements to acceptance cases.
- Major commercial, financial, accounting, legal, hosting, security architecture or paid-service decisions still require founder approval as applicable. Professional reviews, real hardware testing and production release approval remain mandatory.
- For scheduling, target one usable vertical slice at a time; at two hours/day prioritize accepted functionality over PR count. Estimates are planning ranges, not dates or guarantees.

## Delivery cadence approved 28 December 2026
The founder approved functional-package implementation, grouped code and regression tests, explicit stopping criteria and requirement-based progress rather than repeated micro-increments. Use [Phase 1B acceptance ledger](docs/PHASE_1B_ACCEPTANCE.md) as the controlling closure checklist for the current branch. Do not add optional refinements after a package meets its mandatory exit conditions; do not defer a security prerequisite to manufacture completion. Keep full production release and integrated tenant/restore gates at their approved milestones. No change to approved architecture, product requirements or phase dependencies.

## Revised execution sequence

| Milestone | Work and exit gate | Status |
|---|---|---|
| 0 — Design and traceability | Maintain architecture, ERD, API, threat model, requirements and decision register; finalize affected details before code | Ongoing; foundation design approved |
| 1A — Runtime foundation | Git, CI, API, control DB, migrations, health, least privilege | Passed |
| 1B — Operational identity | Enrollment/invitation, provider/account lifecycle, scoped session list/revocation, audited recovery/notifications, owner/admin MFA, production-bound logout and delayed-event reconciliation design; actual negative and integration tests | Next |
| 1C — Tenant and branch foundation | Resumable provisioning of two physically separate organization DBs, migration versioning, trusted tenant routing, owner-only branch creation, role/operation permissions, entitlement checks and audit; adversarial cross-tenant API, DB, job, export, storage and branch tests | Pending |
| 1D — Minimum integrated operational controls | Minimal separate owner administration, monitoring, backup and quarantined restore for actual tenant/control/identity state; reconcile denials before any protected access; prove restore isolation; document failure handling | Pending |
| 2 — Shared business operations | Catalog/units, customers/suppliers, currency/periods, double-entry ledger, stock and valuation, purchases, sales, payments, returns and reports; accountant-approved rules and ledger/stock reconciliation with concurrent and failure tests | Pending |
| 3 — Restaurant vertical slice + Windows | Restaurant tables, menu, recipes, QR, kitchen, POS, receipts, cashier/employee shifts and reporting. Integrate with shared modules, not duplicated stock/ledger logic. Desktop technology/hardware gate, Arabic/English UI and actual print/scanner/network tests | Pending |
| 4 — Owner administration and commercial controls | Full owner console, all three billing models, licenses/subscriptions, support authorization, updates, signed releases, backups, audit/monitoring; commercial decisions approved before affected work | Pending |
| 5 — Restaurant pilot | Production security/restore and legal/accounting reviews, devices and load tests, support and rollback, real-user acceptance; limited release only by founder approval | Pending |
| 6 — Unified mobile | Secure sign-in, permission revocation, reports, monitoring, notifications, branch switching and template adaptation | Pending |
| 7 — Retail and supermarket | Variants, units, weighing/scales, labels, barcode and high-throughput POS | Pending |
| 8 — Pharmacy | Batch/expiry/FEFO, alerts and returns; regulated scope only after legal approval | Pending |
| 9 — E-commerce | Storefront, cart, checkout, stock reservations, shipping, coupons, payments, refunds and ledger reconciliation; public API security | Pending |
| 10 — Full commercial readiness | Full-scope regression, performance, security, disaster recovery, documentation, support, localization, independent reviews and founder launch approval | Pending |

Dependencies: core before shared operations; accounting and inventory before template sales; public API security before QR/storefront; real hardware gate before final desktop commitment. Tests, localization and documentation continuous. All templates and the full owner/admin/mobile/public web scope remain in the final product.

## Next implementation queue (start here after the planning PR passes)
1. **Identity acceptance gap and invitation/enrollment:** identify missing AUTH-POL criteria, map an invitation/admin-approved enrollment state machine to existing account constraints, implement one tested vertical increment. No unrestricted self-registration or automatic email linking. Require real provider/DB integration, exact organization scope, bounded retries/compensation, audit and denial by default. Keep newly enrolled identities ineligible until required checks are met.
2. **Operational account/session management:** scoped lifecycle operations and session visibility/revocation, verified writer and provider logout delivery/reconciliation, authorization, retries and audit; handle unavailable provider fail closed for affected access. Prove immediate local suspension and no impact on other organizations. Avoid changing employee session policy or business shifts.
3. **Privileged access and recovery:** separate admin boundary, mandatory owner/admin MFA and negative tests; invitation/recovery/notification lifecycle and audited authorized recovery. Approve outstanding privileged step-up/absolute-duration rules before implementing affected policy. No privileged client/route exposed without this gate.
4. **Tenant provisioning and branch authorization:** implement resumable creation and migration of separate databases, trusted routing, branch grants, license checks, audited minimal administration; test two independent tenants and adversarial isolation before operational access.
5. **Integrated core acceptance:** connect the operational security/restore controls to actual tenant state and satisfy all Phase 1 gates; then proceed to shared operations. Do not enable production access or restored protected requests before relevant security, reconciliation and isolation gates pass.

This queue allows construction of inert, non-public components without claiming the prior production gate is closed; it does not allow skipping any prerequisite for exposure or phase acceptance.

## Recovery/security backlog retained — no production acceptance
PR #38 is the last verified code increment: merge ea514f2b27ae3858c45ce49995be1077e271d225; CI 50493239234, 187 unit cases, 17 Foundation/EF markers and actual PostgreSQL/Keycloak regressions. PR #24–38 established disposable control DB restore, denial replay, authenticated encryption, outbox, verified archive publication/acknowledgement, same-host separate storage, wrapped keys, rotation, local atomic activation and cooperative CAS. The following remain open:
- Before serving any protected restored data: trustworthy independent denial evidence, reconciliation of delayed/lost events and all applicable security state, fail-closed missing/stale evidence, actual control/identity/tenant restoration and isolation. No production restore cutover on the basis of fixture results.
- Before a production pilot: approved RPO/RTO and hosting/data residency, off-host independent failure-domain backups, secure key custody and recovery after complete host loss, authenticated and authorized monotonic key activation and durable trust anchors, failure/concurrency and relevant power-loss/remote-storage testing, backup monitoring and restore rehearsal. Select the actual production mechanism after material architecture/cost approval; do not extend local fixture variants solely for completeness.
- Before enabling automatic archival/deletion: all DEC-027 safety proofs, hold/access audit and privacy/jurisdiction review. Keep purge disabled; no age-only deletion of denial barriers. Retention policy itself remains unchanged.
- Actual long-running employee operation, native client security, owner/admin MFA, no hidden idle logout, and financial-shift continuity remain acceptance gates. A simulated elapsed-time test is not a 24-hour operational test.

## Non-negotiable approved constraints
Centralized online-only modular monolith; .NET/PostgreSQL and physically separate database per organization; organization-scoped individual identities with no shared accounts or cross-org linking; backend authorization and owner-controlled branch creation; five-minute access tokens, secure automatic rotating refresh with reuse detection, unified 12-hour absolute original-authentication session cap for every account under DEC-028, no idle logout, immediate revocation/suspension, mandatory owner/admin MFA; audited recovery and notification; DEC-027 retention unchanged; double-entry accounting, Arabic/English, all five templates, all three commercial models, Windows customer/admin, unified mobile, QR and e-commerce; no paid dependency or commercial deployment without applicable approval.

## Historical roadmap (preserved verbatim)

# Roadmap
0. Design: traceability, architecture, ERD, API, accounting/security, test/deploy strategy; founder approval. Finalize details before affected implementation.
1. Foundation: Git, CI, runtime, control DB, authentication, tenant provisioning, branch and role grants, entitlement, audit, minimal owner administration, monitoring/backups. Gate: isolated tenants and restore rehearsal.
2. Shared operations: catalog, units, ledger, currency, periods, inventory valuation, purchases, supplier/customer, sales/payments, returns, reports; accountant-approved rules and reconciliation gate.
3. Restaurant + Windows: tables, menu, QR, kitchen, recipe, POS, receipts, cash close, reports; hardware selection/test gate.
4. Full owner console and operational controls: billing (all three models), subscriptions, support, updates, backups, signed releases and recovery. Commercial rules approval needed.
5. Restaurant pilot: real devices, network, accounting/security/legal reviews; limited release only by founder approval.
6. Unified mobile: authorized reports, monitoring, notifications, branch switching, template adaptation.
7. Retail and supermarket: variants, weighing, scales, labels, POS throughput.
8. Pharmacy: batch/expiry/FEFO and alerts; regulated functionality only after legal review.
9. E-commerce: storefront, cart, checkout, customer, shipping, coupons, reservations, payment/accounting integration.
10. Full commercial readiness: regression, performance, security, recovery, support, documentation and founder launch approval.
Dependencies: core before shared operations; accounting/inventory before template sales; public API security before QR/storefront; hardware gate before final desktop commitment. Tests, localization and documentation continuous. No delivery dates committed.

## Current milestone
**21 December 2026: DEC-028 supersedes all earlier differing session durations; the historical milestone and CI evidence below do not change the new requirement.**
Phase 1A passed. Phase 1B ongoing; Keycloak and internal session foundations verified through PR #26. DEC-020–025 approved; implement one organization per account, atomic suspension, 5-minute access token, uniform 12-hour absolute authentication deadline under DEC-028, no idle logout, no fixed business shift hours, multiple devices, audited recovery and mandatory admin/owner MFA. Verify independent accounts and tenant isolation before operational access. Continue enrollment, provider/session writer, recovery, MFA, client flows, provisioning, branch and permission gates. Phase 1 as a whole remains open. No later scope has been removed.

Current correction: PR #13 closed unmerged; PR #14 verified open-ended internal sessions under DEC-026. PR #15 verified actual provider renewal/expiry/logout boundaries; PR #16 verified signed logout notification validation; PR #17 verified actual backchannel delivery; PR #18 verified durable replay receipts and targeted revocation; PR #19 adds verified event-to-database integration and concurrent tests. Complete provider renewal, verified logout delivery, secure client and privileged policy, then test continuous overnight operation and multiple shifts as applicable before production acceptance.

DEC-027: retention assessment and actual quarantined logical restore/replay of a verified receipt passed PR #23 and #24; PR #25 verified targeted revocation and account suspension replay; PR #26 verified committed-state restore on a fresh PostgreSQL cluster after source volume removal; PR #27 tests authenticated encrypted recovery. Full restore, independently durable denial state, lost-event reconciliation and production archive/purge remain open. Continue operational account/session management, enrollment, recovery, MFA and tenant provisioning in Phase 1B after applicable security gates.
