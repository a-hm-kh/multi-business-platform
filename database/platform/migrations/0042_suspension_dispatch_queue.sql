-- Exact realm-scoped automatic suspension dispatch. No caller-supplied
-- request. A disabled readback is not proof of upstream session invalidation.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=42 AND name='suspension_dispatch_queue') AS already_applied \gset
\if :already_applied
\echo 'Migration 0042 already applied.'
\else
ALTER TABLE control.provider_suspension_reconciliation
 ADD COLUMN attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0),
 ADD COLUMN lease_id uuid,
 ADD COLUMN lease_until timestamptz,
 ADD CONSTRAINT ck_provider_suspension_lease CHECK((lease_id IS NULL)=(lease_until IS NULL));

CREATE FUNCTION control.claim_provider_suspension(p_issuer text)
RETURNS TABLE(request_id uuid,lease_id uuid,organization_id uuid,ownership_nonce uuid,provider_subject uuid,credential_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_request uuid; v_lease uuid:=gen_random_uuid(); v_now timestamptz:=clock_timestamp(); target record;
BEGIN
 IF p_issuer IS NULL OR p_issuer !~ '/realms/business$' THEN RETURN; END IF;
 SELECT q.request_id INTO v_request
 FROM control.provider_suspension_reconciliation q
 JOIN control.provider_enrollment_reservations r ON r.request_id=q.request_id
 JOIN control.approved_enrollments a ON a.request_id=r.approval_request_id
 JOIN control.account_management_audit h ON h.id=q.audit_id
 JOIN control.identity_accounts i ON i.id=a.account_id AND i.organization_id=r.organization_id
 JOIN control.recipient_password_setups p ON p.request_id=r.request_id
 JOIN control.external_identities x ON x.account_id=i.id AND x.issuer=r.issuer AND x.subject=r.provider_subject::text
 WHERE r.issuer=p_issuer AND q.observed_at IS NULL AND a.activated_at IS NOT NULL
 AND a.cancelled_at IS NULL AND NOT i.is_active AND h.action='account_suspended'
 AND h.target_account_id=i.id AND h.organization_id=r.organization_id
 AND p.observed_at IS NOT NULL AND p.provider_credential_id IS NOT NULL
 AND (q.lease_until IS NULL OR q.lease_until<=v_now)
 ORDER BY q.queued_at,q.request_id LIMIT 1 FOR UPDATE OF q SKIP LOCKED;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO target FROM control.resolve_pending_provider_suspension(v_request);
 IF NOT FOUND THEN RETURN; END IF;
 UPDATE control.provider_suspension_reconciliation q SET lease_id=v_lease,
 lease_until=clock_timestamp()+interval '2 minutes',attempts=q.attempts+1
 WHERE q.request_id=v_request AND q.observed_at IS NULL
 AND (q.lease_until IS NULL OR q.lease_until<=v_now);
 IF NOT FOUND THEN RETURN; END IF;
 RETURN QUERY SELECT v_request,v_lease,target.organization_id,target.ownership_nonce,target.provider_subject,target.credential_id;
END
$fn$;

CREATE FUNCTION control.observe_claimed_provider_suspension(p_request uuid,p_lease uuid,p_issuer text,p_org uuid,p_nonce uuid,p_subject uuid,p_credential uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_issuer IS NULL OR p_issuer !~ '/realms/business$' THEN RETURN false; END IF;
 PERFORM 1 FROM control.provider_suspension_reconciliation q
 JOIN control.provider_enrollment_reservations r ON r.request_id=q.request_id
 WHERE q.request_id=p_request AND q.lease_id=p_lease AND q.lease_until>clock_timestamp()
 AND q.observed_at IS NULL AND r.issuer=p_issuer FOR UPDATE OF q;
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM control.resolve_pending_provider_suspension(p_request) r
 WHERE r.organization_id=p_org AND r.ownership_nonce=p_nonce AND r.provider_subject=p_subject
 AND r.credential_id=p_credential) THEN RETURN false; END IF;
 UPDATE control.provider_suspension_reconciliation q SET observed_at=clock_timestamp(),lease_id=NULL,lease_until=NULL
 WHERE q.request_id=p_request AND q.lease_id=p_lease AND q.lease_until>clock_timestamp() AND q.observed_at IS NULL;
 RETURN FOUND;
END
$fn$;

-- Legacy manual observation cannot acknowledge an outstanding automatic
-- lease. No operational login is given both manual and automatic claims.
CREATE OR REPLACE FUNCTION control.observe_provider_suspension(p_request uuid,p_org uuid,p_nonce uuid,p_subject uuid,p_credential uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_request IS NULL OR p_org IS NULL OR p_nonce IS NULL OR p_subject IS NULL OR p_credential IS NULL THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_request::text,52405));
 IF NOT EXISTS(SELECT 1 FROM control.resolve_pending_provider_suspension(p_request) r
 WHERE r.organization_id=p_org AND r.ownership_nonce=p_nonce AND r.provider_subject=p_subject
 AND r.credential_id=p_credential) THEN RETURN false; END IF;
 UPDATE control.provider_suspension_reconciliation SET observed_at=clock_timestamp()
 WHERE request_id=p_request AND observed_at IS NULL AND lease_id IS NULL;
 RETURN FOUND;
END
$fn$;
REVOKE ALL ON FUNCTION control.claim_provider_suspension(text),
 control.observe_claimed_provider_suspension(uuid,uuid,text,uuid,uuid,uuid,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(42,'suspension_dispatch_queue');
\endif
COMMIT;
