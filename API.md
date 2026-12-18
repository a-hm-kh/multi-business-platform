# API — proposed contract conventions
REST /api/v1; separate /admin/v1 and /public/v1 with distinct security policies. OpenAPI contract first; versioned schemas, pagination, standardized problem responses, correlation IDs. Never trust client tenant identifiers. Branch selector is validated against grants. Server calculates prices, taxes and totals; clients cannot post arbitrary ledger values through sales APIs.
| Route (illustrative) | Operation | Security |
|---|---|---|
| GET /api/v1/branches | authorized branches | membership |
| POST /api/v1/sales/invoices | finalize sale | sales.create, branch, entitlement, idempotency |
| POST /api/v1/sales/invoices/{id}/reversals | correct posted sale | sales.approve, branch, reason |
| GET /api/v1/accounting/reports | reports | accounting.view, branch/consolidated scope |
| POST /admin/v1/organizations | provision | admin MFA, audit, idempotency |
| POST /admin/v1/organizations/{id}/branches | create branch | owner admin only |
| GET /public/v1/menus/{token} | public menu | opaque scoped token, rate limit |
| POST /public/v1/orders | submit QR order | scoped session, validation, idempotency |
Authentication: standards-based OIDC/OAuth authorization code with PKCE for native clients; browser protected session; admin separate audience. No embedded client secrets. Refresh rotation/revocation; session suspension enforced. Return 401 unauthenticated, 403 forbidden (or 404 to avoid resource disclosure), 409 conflict, 422 validation, 429 throttled. Retry only safe/idempotent operations. SignalR subscriptions authorized per tenant/branch; reconnect fetches current state. Full endpoint schemas pending; self-hosted Keycloak approved.

## 0.2 actual route source
| Route | Contract |
|---|---|
| GET /health/live | HTTP 200, {"status":"healthy"}; process responds |
| GET /health/ready | HTTP 200 or 503, status healthy/unhealthy; checks DB connectivity, migration marker and registry read access |
| GET /openapi/v1.json | Development-only generated OpenAPI document |
Both health responses disable caching and contain no tenant data or DB error details. All example business/admin/public routes above remain design, not implemented. Application startup outside Development is rejected.

## Approved identity contract constraints (DEC-020–025)
No cross-organization account selection or shared identity. Separate login credentials per organization; organization selector is verified against the account's sole scope. Future account/session administration endpoints must deny cross-tenant discovery and mutations and audit enrollment, suspension, recovery, login/logout and session revocation. Multiple devices permitted; session list and per-session revoke are required. Five-minute access tokens and secure refresh; DEC-026 supersedes the ordinary employee 12-hour session limit, with no idle or fixed-clock logout. Authentication renewal and employee switching must not close operational shifts. Admin/owner MFA mandatory. No operational endpoint added by this policy update.
