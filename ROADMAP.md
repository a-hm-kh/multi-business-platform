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
Phase 1A — repository, local runtime, control registry, readiness and verification harness. Code authored in 0.2; runtime verification blocked by environment. Next: execute the foundation checks and fix actual failures; only then implement the identity and provisioning slices within Phase 1, with separate admin authorization. Phase 1 as a whole remains open. No later scope has been removed.
