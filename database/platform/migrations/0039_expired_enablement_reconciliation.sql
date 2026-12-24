-- Reconcile only an expired, never-activated enrollment whose enablement
-- could have reached Keycloak. Never adopt, delete, activate or re-enable.
-- A successful disabled readback is not proof against delayed writes.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=39 AND name='expired_enablement_reconciliation') AS already_applied \gset
\if :already_applied
\echo 'Migration 0039 already applied.'
\else
CREATE TABLE control.expired_enablement_reconciliation (
 request_id uuid PRIMARY KEY REFERENCES control.provider_enablements(request_id) ON DELETE RESTRICT,
 queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0),
 lease_id uuid,
 lease_until timestamptz,
 last_disabled_at timestamptz,
 next_check_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK((lease_id IS NULL)=(lease_until IS NULL)),
 CHECK(last_disabled_at IS NULL OR last_disabled_at>=queued_at)
);
-- Private view, used only inside dedicated definer functions. Existing
-- enablement/activation paths hold the reservation lock and reject expiry.
CREATE VIEW control.expired_enablement_targets AS
 SELECT r.request_id,r.organization_id,r.ownership_nonce,r.issuer,r.provider_subject,p.provider_credential_id
 FROM control.provider_enrollment_reservations r
 JOIN control.provider_enablements b ON b.request_id=r.request_id
 JOIN control.approved_enrollments a ON a.request_id=r.approval_request_id
 JOIN control.recipient_password_setups p ON p.request_id=r.request_id
 JOIN control.recipient_handoff_challenges h ON h.request_id=r.request_id
 JOIN control.identity_accounts i ON i.id=a.account_id AND i.organization_id=r.organization_id
 JOIN control.organization_memberships m ON m.account_id=i.id AND m.organization_id=i.organization_id
 JOIN control.external_identities x ON x.account_id=i.id AND x.issuer=r.issuer AND x.subject=r.provider_subject::text
 WHERE r.staged_at IS NOT NULL AND a.activated_at IS NULL AND a.cancelled_at IS NULL
 AND a.issuer=r.issuer AND a.subject=r.provider_subject::text
 AND NOT i.is_active AND NOT m.is_active AND NOT x.is_active
 AND p.observed_at IS NOT NULL AND p.provider_credential_id IS NOT NULL
 AND (r.expires_at<=clock_timestamp() OR h.expires_at<=clock_timestamp())
 AND NOT EXISTS(SELECT 1 FROM control.customer_sessions s WHERE s.account_id=i.id)
 AND NOT EXISTS(SELECT 1 FROM control.account_state_audit v WHERE v.account_id=i.id)
 AND NOT EXISTS(SELECT 1 FROM control.external_identities e WHERE e.account_id=i.id
 AND (e.issuer<>r.issuer OR e.subject<>r.provider_subject::text));
REVOKE ALL ON TABLE control.expired_enablement_reconciliation,control.expired_enablement_targets
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.claim_expired_enablement(p_issuer text)
RETURNS TABLE(request_id uuid,lease_id uuid,organization_id uuid,ownership_nonce uuid,provider_subject uuid,credential_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_request uuid; v_lease uuid:=gen_random_uuid(); v_now timestamptz:=clock_timestamp();
BEGIN
 IF p_issuer IS NULL OR p_issuer !~ '/realms/business$' THEN RETURN; END IF;
 SELECT t.request_id INTO v_request
 FROM control.expired_enablement_targets t
 JOIN control.provider_enrollment_reservations r ON r.request_id=t.request_id
 LEFT JOIN control.expired_enablement_reconciliation q ON q.request_id=t.request_id
 WHERE t.issuer=p_issuer AND (q.next_check_at IS NULL OR q.next_check_at<=v_now)
 AND (q.lease_until IS NULL OR q.lease_until<=v_now)
 ORDER BY coalesce(q.next_check_at,r.reserved_at),r.request_id
 LIMIT 1 FOR UPDATE OF r SKIP LOCKED;
 IF NOT FOUND THEN RETURN; END IF;
 -- Re-read eligibility after acquiring the reservation lock. In-flight
 -- activation must have committed before the claim can see the target.
 IF NOT EXISTS(SELECT 1 FROM control.expired_enablement_targets t WHERE t.request_id=v_request AND t.issuer=p_issuer)
 THEN RETURN; END IF;
 INSERT INTO control.expired_enablement_reconciliation AS q(request_id,lease_id,lease_until,attempts)
 VALUES(v_request,v_lease,v_now+interval '2 minutes',1)
 ON CONFLICT ON CONSTRAINT expired_enablement_reconciliation_pkey DO UPDATE
 SET lease_id=v_lease,lease_until=v_now+interval '2 minutes',attempts=q.attempts+1
 WHERE q.next_check_at<=v_now AND (q.lease_until IS NULL OR q.lease_until<=v_now);
 IF NOT FOUND THEN RETURN; END IF;
 RETURN QUERY SELECT t.request_id,v_lease,t.organization_id,t.ownership_nonce,t.provider_subject,t.provider_credential_id
 FROM control.expired_enablement_targets t WHERE t.request_id=v_request AND t.issuer=p_issuer;
END
$fn$;
CREATE FUNCTION control.observe_expired_enablement_disabled(p_request uuid,p_lease uuid,p_issuer text,p_org uuid,p_nonce uuid,p_subject uuid,p_credential uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 PERFORM 1 FROM control.provider_enrollment_reservations r WHERE r.request_id=p_request FOR UPDATE;
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM control.expired_enablement_targets t WHERE t.request_id=p_request
 AND t.issuer=p_issuer AND t.organization_id=p_org AND t.ownership_nonce=p_nonce
 AND t.provider_subject=p_subject AND t.provider_credential_id=p_credential) THEN RETURN false; END IF;
 UPDATE control.expired_enablement_reconciliation q
 SET last_disabled_at=clock_timestamp(),next_check_at=clock_timestamp()+interval '5 minutes',
 lease_id=NULL,lease_until=NULL
 WHERE q.request_id=p_request AND q.lease_id=p_lease AND q.lease_until>clock_timestamp();
 RETURN FOUND;
END
$fn$;
REVOKE ALL ON FUNCTION control.claim_expired_enablement(text),control.observe_expired_enablement_disabled(uuid,uuid,text,uuid,uuid,uuid,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(39,'expired_enablement_reconciliation');
\endif
COMMIT;
