# Logout notifications and security record retention — approved policy
Date: 2026-12-18. Status: founder-approved policy (DEC-027). Production deletion remains gated on safety acceptance and jurisdictional review.

## Separate data classes
| Class | Approved retention | Handling |
|---|---|---|
| Raw access, refresh or logout token; password | Never persist in logs/receipts | Memory only as required for processing; never log |
| Logout event receipt (issuer, event ID, subject, session ID, received time) | 90 days online, subject to safety prerequisites | Restricted operational investigation and deduplication; purge after expiry only once replay/delivery and restore guarantees have been verified |
| Security audit (login/logout/revocation, suspension, recovery, sensitive actions) | 12 months total, including first 90 days online and remainder in encrypted restricted archive | Minimum necessary actor, action, scope, timestamp and outcome; access audited; controlled deletion after retention |
| Technical revocation barrier and revoked-session binding | No age-only deletion; retain until verified safe | Compact minimal or keyed pseudonymous identifier when safe, with controlled key rotation; maintain denial through outages, reauthentication and restores |
| Incident investigation/legal hold | Case-specific documented exception | Authorized narrow hold; review and release; no unrestricted indefinite retention |
| Financial/accounting audit records | Separate accounting/legal policy | Never delete as a side effect of security log cleanup |

## Safety prerequisites for purging a receipt or barrier
- A receipt is not the same as the revocation state. Purging history must never reactivate a session.
- Retain technical revocation state until the provider session cannot mint any credential accepted by the platform, all previously issued credentials are outside their verified lifetime plus a conservative safety margin, delayed events are handled, and the same session cannot be issued again through a stale binding or restored backup. Provider expiry alone is not evidence that these conditions hold.
- A restore must reconcile current revocations before serving protected requests. Old backups must expire on their own approved schedule or receive a reconciliation mechanism. Do not remove the last durable denial marker before proving restore safety.
- Minimize identifiers and segregate technical denial state from human-readable logs. Use encryption, scoped access, no raw tokens or unnecessary personal data. Do not deploy pseudonymization or key rotation without proving exact lookup and no revival.
- Set an audited, least-privilege cleanup job only after acceptance tests cover age boundaries, duplicate events, failed cleanup, active/revoked sessions, concurrent issue/logout, delayed notifications, restore and legal holds. Monitor backlog and storage growth.
- Production retention must be reviewed against actual deployment jurisdictions, contracts and privacy obligations. These 90-day/12-month values are approved product defaults, not legal minimums. OWASP guidance recommends defined retention and avoiding storage beyond the necessary period: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html . OIDC backchannel logout specification: https://openid.net/specs/openid-connect-backchannel-1_0.html .
- Current development receipts and barriers are not auto-purged. Automatic deletion remains disabled until safe replay, restore, hold and legal/privacy acceptance criteria are met.
