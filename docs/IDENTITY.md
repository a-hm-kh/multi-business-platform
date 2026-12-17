# Identity and access — Phase 1B
## Scope and dependencies
Source traceability: SRC-0073, SRC-0102–0105, SRC-0148–0153, SRC-0334–0338, SRC-0468, SRC-0482. This slice implements only the provider-neutral organization-access prerequisite. The full identity and access phase remains open.
 
| Acceptance criterion | Evidence required | Current scope |
|---|---|---|
| An active customer session is eligible only for its server-bound active organization and account membership | Positive and adversarial unit tests | Implemented; 28 policy unit cases passed (run 50050360533) |
| Missing, suspended, mismatched, expired or revoked records fail closed | Negative unit tests | Implemented; 28 policy unit cases passed (run 50050360533) |
| Admin, public and unknown session audiences cannot use customer access policy | Negative unit tests | Implemented; 28 policy unit cases passed (run 50050360533) |
| Requests cannot supply trusted account/session state | Authenticated adapter and direct API integration tests | Pending |
| Individual login, secure password hashing, password change, throttling and session revocation | Provider and persistence design; integration tests | Pending |
| Admin authentication boundary and MFA | Separate admin audience and integration tests | Pending |
| Branch grants, module permissions and entitlement enforcement | Later authorization services and adversarial tests | Pending |
| Independent tenant routing and DB isolation | Two actual tenant DBs; adversarial tests | Pending |

## Trust boundary
`CustomerAccessPolicy` takes authoritative, independently resolved records from the server and checks account, session, organization and membership consistency, activity, validity time and audience. Request organization selection is not evidence of access. Each session is scoped to one organization at a time; this does not establish whether an account may have multiple memberships. No HTTP endpoint, token issuer, credential store or authentication provider is added. No credentials or real customer data are introduced. A true result is a prerequisite, never a branch or operation permission. Do not bind these records from HTTP input or trust client claims without verification. Future persistence must check the authoritative current revocation/account/membership state at the security boundary and prevent time-of-check/time-of-use bypasses.

## Decisions before affected implementation
- Keycloak/OIDC with PKCE approved; no custom token cryptography. Implement verified issuer/subject mapping and isolated provider integration.
- Whether one account may belong to multiple organizations. The current policy does not settle this choice.
- Account enrollment/recovery and admin MFA workflows; tenant/branch authorization remains server-side.

## Verification
Run unchanged Foundation workflow, including all earlier Docker/PostgreSQL/API regressions, plus the new xUnit cases. Record actual CI commit and results before merging. Do not start a later phase on the basis of policy tests alone.

## Identity registry increment
Migration 0002 adds inactive-by-default account and membership metadata and a customer-only session table. The composite membership foreign key rejects sessions that reference an unrelated organization; invalid time ranges, duplicate membership and deletion of referenced membership are constrained. The schema can represent multiple memberships without approving that business policy or exposing any way to create them. No provider identifiers, passwords, bearer tokens or admin sessions are stored. No write permission is granted to the ordinary API runtime; no login/session issuance endpoint is added. A separate authorized writer and a verified authentication adapter are required later. Health checks verify both migrations and mappings. The existing disposable smoke suite now exercises constraints and runtime write denial against actual PostgreSQL with rollback-only test data. CI passed in runs 50051262623 and 50051273059; PR #3 merged.

## Approved provider and AUTH-02–04 local foundation
Keycloak community self-hosted is approved; no license/subscription/user fees for authentication software. The dedicated identity Compose project uses PostgreSQL with a separate non-superuser database owner, no exposed database port, loopback-only HTTP/health ports and disposable generated bootstrap credentials. No operational/control database is attached. Keycloak 26.8.3 is pinned by version; image digest and vulnerability checks are still required before production. Business realm contains only an empty native development client with exact loopback redirect, authorization-code S256 PKCE, no implicit or password grant. Platform-admin realm client is disabled until enforced MFA and privileged authentication are tested. Registration and password reset are disabled until controlled enrollment and SMTP/recovery implementation. No real accounts or passwords in source. No web or mobile client configuration yet. `python3 scripts/verify-identity.py` starts a uniquely named disposable stack, validates OIDC discovery, signing keys, realm separation, PKCE/redirect rejection, disabled password grant/admin client, DB privileges and restart, and cleans up. This is a local HTTP-only probe, not a successful user login or JWT validation by ASP.NET Core. No paid dependency or production deployment. Future slices: standard middleware, issuer/subject mapping, session binding, enrollment, recovery and mandatory MFA, then client flow and security tests. Cross-organization membership policy remains open.
