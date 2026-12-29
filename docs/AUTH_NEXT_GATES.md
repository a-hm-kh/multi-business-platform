# Ordered authentication acceptance gates after PR #19
Owner: engineering; sequence chosen for the founder's request to complete four successive increments. No product-policy changes. Each gate requires all applicable existing CI jobs to pass and the exact head to be merged before starting the next implementation. A passing test fixture is not production acceptance.

## 1 — Callback processing and acknowledgement (PR #20, accepted)
- Bound method, media type, body and token size, including chunked requests.
- Verify signed event before any persistence call.
- Return success only after durable commit; invalid or conflicting events fail; dependency failure or uncertain commit outcome is retryable, cancellation is not success.
- Verify adversarial malformed input and deterministic commit/failure tests, preserve all prior tests.
- No deployment route.

## 2 — Actual HTTP delivery and outage/retry (PR #21, accepted)
- Use a disposable loopback HTTP host to exercise the exact callback processor with real provider discovery keys and the dedicated writer. Keep ordinary API runtime read-only. No production endpoint.
- Test real provider logout token received via the isolated receiver, forwarded to the HTTP host; prove response code, replay, invalid/tampered requests and post-commit denial with actual database.
- Simulate actual database unavailability or an intentionally unreachable fixture connection and verify 503, no acknowledgement and successful retry when available. Distinguish lost acknowledgement from failed transaction.
- Ensure no raw tokens in logs or response, no implicit closing of financial shifts. A fixture receiver acknowledging before commit is not suitable for deployment.

## 3 — Missing/delayed event reconciliation (PR #22 prerequisite accepted; durable reconciliation pending)
- Establish empirically whether Keycloak introspection reports an access token inactive after provider logout; Keycloak 26.8.3 requires the introspecting confidential client to be in the token audience (https://www.keycloak.org/docs/26.8.3/upgrading/); use a disposable confidential resource-server client with existing audience platform-business-api, no interactive login or service-account grant. Do not disable the audience check; if used, confidential service credentials must be scoped, server-only, and isolated from business clients. Never assume this behavior without a test.
- Define fail-closed response to provider verification outage at security-sensitive boundaries without shutting down the application or closing a register. Distinguish invalid identity from unavailable dependency. Do not silently relax the five-minute access-token rule or the signed logout freshness gate.
- No claim of instantaneous external logout when network delivery is impossible. Local account suspension/revocation remains database enforced; recovery must not allow stale access to continue. Test delayed/lost notification scenarios and recovery. No business endpoints until approved assurance is met.

## 4 — Retention and restore safety groundwork (DEC-027, PR #23 accepted; PR #24 actual logical restore prerequisite accepted; PR #25 additional denial replay accepted; PR #26 independent cluster source-loss recovery accepted; PR #27 authenticated encrypted recovery pending)
- Keep 90-day receipt history and 12-month security audit policy separate from technical revocation state; no raw credential retention.
- Define explicit safety proof requirements for removing the last denial marker, including replay, reissue, provider credentials, delayed delivery and backup reconciliation. Never use age alone. Test age boundaries, legal holds, missing proof and failures fail closed.
- Add a disposable restore test or narrow policy predicate with tests before introducing any purge job. A policy predicate alone is not complete restore acceptance.
- No automatic deletion or archive rollout until actual restore, privacy/jurisdiction and production acceptance gates are satisfied.

Related requirements AUTH-POL-01–13, decisions DEC-020–027. Later prerequisites: account invitation/approval, session management interfaces, owner and platform administrator MFA, recovery and notifications, branch and separate tenant database provisioning/isolation. This document does not reorder the project's commercial rollout.


## Current execution order — founder-approved revision, 19 December 2026
The preceding four preliminary gates are accepted; PR #27–38 extended disposable recovery fixtures, culminating in verified concurrent activation CAS. Full durable reconciliation, production backup and retention safety remain open. The revised ROADMAP.md now governs implementation order: operational enrollment, scoped account/session management and reconciliation, privileged MFA/recovery, tenant provisioning and branch/permission isolation, then integrated core acceptance. The listed gates remain mandatory before the relevant protected operations, production restore or purge; development of inert components is not production acceptance. No automatic deletion or relaxed security policy.

## DEC-028 unified session policy supersession (21 December 2026)
Every role has the same 12-hour original-authentication cap; no idle-only termination. Access tokens remain five minutes, refresh rotation/reuse detection remains mandatory, and fresh interactive login at the cap is required. Existing MFA, revocation, recovery, isolation, audit, retention and restore requirements remain unchanged. Update acceptance criteria and native client design; keep earlier test evidence as history. Full 1B completion requires operational enrollment/activation, session controls, actual recovery/notification and separate admin/owner MFA, plus reconciliation and full regression. Do not equate development-only fixtures with completion.
