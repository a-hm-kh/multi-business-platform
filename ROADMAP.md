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
Phase 1A passed. Phase 1B ongoing; Keycloak and internal session foundations verified through PR #26. DEC-020–025 approved; implement one organization per account, atomic suspension, 5-minute access token, open-ended ordinary employee operational sessions under DEC-026, no idle or fixed-clock logout, multiple devices, audited recovery and mandatory admin/owner MFA. Verify independent accounts and tenant isolation before operational access. Continue enrollment, provider/session writer, recovery, MFA, client flows, provisioning, branch and permission gates. Phase 1 as a whole remains open. No later scope has been removed.

Current correction: PR #13 closed unmerged; PR #14 verified open-ended internal sessions under DEC-026. PR #15 verified actual provider renewal/expiry/logout boundaries; PR #16 verified signed logout notification validation; PR #17 verified actual backchannel delivery; PR #18 verified durable replay receipts and targeted revocation; PR #19 adds verified event-to-database integration and concurrent tests. Complete provider renewal, verified logout delivery, secure client and privileged policy, then test continuous overnight operation and multiple shifts as applicable before production acceptance.

DEC-027: retention assessment and actual quarantined logical restore/replay of a verified receipt passed PR #23 and #24; PR #25 verified targeted revocation and account suspension replay; PR #26 verified committed-state restore on a fresh PostgreSQL cluster after source volume removal; PR #27 tests authenticated encrypted recovery. Full restore, independently durable denial state, lost-event reconciliation and production archive/purge remain open. Continue operational account/session management, enrollment, recovery, MFA and tenant provisioning in Phase 1B after applicable security gates.
