# Identity and access — Phase 1B
## Scope and dependencies
Source traceability: SRC-0073, SRC-0102–0105, SRC-0148–0153, SRC-0334–0338, SRC-0468, SRC-0482. This slice implements only the provider-neutral organization-access prerequisite. The full identity and access phase remains open.
 
| Acceptance criterion | Evidence required | Current scope |
|---|---|---|
| An active customer session is eligible only for its server-bound active organization and account membership | Positive and adversarial unit tests | Implemented policy; CI pending |
| Missing, suspended, mismatched, expired or revoked records fail closed | Negative unit tests | Implemented policy; CI pending |
| Admin, public and unknown session audiences cannot use customer access policy | Negative unit tests | Implemented policy; CI pending |
| Requests cannot supply trusted account/session state | Authenticated adapter and direct API integration tests | Pending |
| Individual login, secure password hashing, password change, throttling and session revocation | Provider and persistence design; integration tests | Pending |
| Admin authentication boundary and MFA | Separate admin audience and integration tests | Pending |
| Branch grants, module permissions and entitlement enforcement | Later authorization services and adversarial tests | Pending |
| Independent tenant routing and DB isolation | Two actual tenant DBs; adversarial tests | Pending |

## Trust boundary
`CustomerAccessPolicy` takes authoritative, independently resolved records from the server and checks account, session, organization and membership consistency, activity, validity time and audience. Request organization selection is not evidence of access. Each session is scoped to one organization at a time; this does not establish whether an account may have multiple memberships. No HTTP endpoint, token issuer, credential store or authentication provider is added. No credentials or real customer data are introduced. A true result is a prerequisite, never a branch or operation permission. Do not bind these records from HTTP input or trust client claims without verification. Future persistence must check the authoritative current revocation/account/membership state at the security boundary and prevent time-of-check/time-of-use bypasses.

## Decisions before affected implementation
- Identity provider / issuer and protocol implementation (existing OIDC/PKCE direction); no custom token cryptography.
- Whether one account may belong to multiple organizations. The current policy does not settle this choice.
- Account enrollment/recovery and admin MFA workflows; tenant/branch authorization remains server-side.

## Verification
Run unchanged Foundation workflow, including all earlier Docker/PostgreSQL/API regressions, plus the new xUnit cases. Record actual CI commit and results before merging. Do not start a later phase on the basis of policy tests alone.
