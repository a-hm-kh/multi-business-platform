-- Resolve the approver from a current server-verified provider session, never an actor UUID.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=12 AND name='session_bound_enrollment_approval') AS already_applied \gset
\if :already_applied
\echo 'Migration 0012 already applied.'
\else
ALTER TABLE control.approved_enrollments
 ADD COLUMN approved_session_id uuid REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 ADD COLUMN cancelled_session_id uuid REFERENCES control.customer_sessions(id) ON DELETE RESTRICT;
-- Lock current local eligibility until the approval transaction completes.
-- Only verified provider tuples from a trusted server may reach this capability.
-- Provider liveness and privileged MFA are separate gates, not inferred here.
CREATE FUNCTION control.resolve_enrollment_approver(p_issuer text,p_subject text,p_sid text,p_org uuid)
RETURNS TABLE(account_id uuid,session_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 RETURN QUERY
 SELECT a.id,s.id FROM control.customer_session_bindings b
 JOIN control.external_identities e ON e.issuer=b.issuer AND e.subject=b.subject AND e.account_id=b.account_id
 JOIN control.identity_accounts a ON a.id=b.account_id
 JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=a.id
 JOIN control.organization_memberships m ON m.account_id=a.id AND m.organization_id=s.organization_id
 JOIN control.organizations o ON o.id=m.organization_id
 JOIN control.enrollment_approver_grants g ON g.account_id=a.id AND g.organization_id=o.id
 WHERE b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid
 AND s.organization_id=p_org AND a.organization_id=p_org AND e.is_active AND a.is_active
 AND m.is_active AND o.status='active' AND s.revoked_at IS NULL
 AND s.issued_at<=clock_timestamp() AND (s.expires_at IS NULL OR s.expires_at>clock_timestamp())
 FOR SHARE OF b,e,a,s,m,o,g;
END
$fn$;
REVOKE ALL ON FUNCTION control.resolve_enrollment_approver(text,text,text,uuid) FROM PUBLIC;
DROP FUNCTION control.approve_customer_enrollment(uuid,uuid,uuid,text,text);
DROP FUNCTION control.cancel_customer_enrollment(uuid,uuid,uuid);
CREATE FUNCTION control.approve_customer_enrollment(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text,p_issuer text,p_subject text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_now timestamptz; v_row control.approved_enrollments%ROWTYPE; v_actor uuid; v_session uuid;
BEGIN
 IF p_request IS NULL OR p_org IS NULL
 OR p_request='00000000-0000-0000-0000-000000000000'
 OR p_org='00000000-0000-0000-0000-000000000000'
 OR p_issuer IS NULL OR p_subject IS NULL
 OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR char_length(p_subject) NOT BETWEEN 1 AND 512
 OR p_issuer !~ '[^[:space:]]' OR p_subject !~ '[^[:space:]]'
 OR p_issuer ~ '[[:cntrl:]]' OR p_subject ~ '[[:cntrl:]]' THEN RETURN false; END IF;
 PERFORM 1 FROM control.organizations WHERE id=p_org AND status='active' FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 -- 24 hours is a conservative development limit, not a final invitation policy.
 INSERT INTO control.approved_enrollments(request_id,organization_id,approved_by,approved_at,expires_at,target_issuer,target_subject,approved_session_id)
 VALUES(p_request,p_org,v_actor,v_now,v_now+interval '24 hours',p_issuer,p_subject,v_session) ON CONFLICT DO NOTHING;
 SELECT * INTO v_row FROM control.approved_enrollments WHERE request_id=p_request FOR UPDATE;
 RETURN FOUND AND v_row.organization_id=p_org AND v_row.approved_by=v_actor AND v_row.approved_session_id IS NOT NULL
    AND coalesce(v_row.target_issuer COLLATE "C"=p_issuer COLLATE "C" AND v_row.target_subject COLLATE "C"=p_subject COLLATE "C",false)
    AND v_row.cancelled_at IS NULL AND (v_row.staged_at IS NOT NULL OR v_row.expires_at>clock_timestamp());
END
$fn$;
CREATE OR REPLACE FUNCTION control.stage_customer_enrollment(p_request uuid,p_org uuid,p_issuer text,p_subject text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_row control.approved_enrollments%ROWTYPE; v_account uuid; v_now timestamptz;
BEGIN
 IF p_request IS NULL OR p_org IS NULL OR p_issuer IS NULL OR p_subject IS NULL
 OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR char_length(p_subject) NOT BETWEEN 1 AND 512
 OR p_issuer !~ '[^[:space:]]' OR p_subject !~ '[^[:space:]]'
 OR p_issuer ~ '[[:cntrl:]]' OR p_subject ~ '[[:cntrl:]]' THEN RETURN NULL; END IF;
 PERFORM 1 FROM control.organizations WHERE id=p_org AND status='active' FOR SHARE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT * INTO v_row FROM control.approved_enrollments
 WHERE request_id=p_request AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND OR v_row.cancelled_at IS NOT NULL OR v_row.approved_session_id IS NULL THEN RETURN NULL; END IF;
 IF v_row.target_issuer IS DISTINCT FROM p_issuer COLLATE "C" OR v_row.target_subject IS DISTINCT FROM p_subject COLLATE "C" THEN RETURN NULL; END IF;
 IF NOT control.can_approve_enrollment(v_row.approved_by,p_org) THEN RETURN NULL; END IF;
 IF v_row.staged_at IS NOT NULL THEN
  IF v_row.issuer COLLATE "C"=p_issuer COLLATE "C" AND v_row.subject COLLATE "C"=p_subject COLLATE "C"
   THEN RETURN v_row.account_id; END IF;
  RETURN NULL;
 END IF;
 v_now:=clock_timestamp();
 IF v_row.expires_at<=v_now THEN RETURN NULL; END IF;
 v_account:=gen_random_uuid();
 -- A uniqueness conflict rolls back the entire subtransaction, including
 -- the account and membership. Never attach an existing provider subject.
 BEGIN
  INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(v_account,p_org,false);
  INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(v_account,p_org,false);
  INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(p_issuer,p_subject,v_account,false);
 EXCEPTION WHEN unique_violation THEN RETURN NULL;
 END;
 UPDATE control.approved_enrollments SET staged_at=v_now,account_id=v_account,issuer=p_issuer,subject=p_subject
 WHERE request_id=p_request;
 RETURN v_account;
END
$fn$;
CREATE FUNCTION control.cancel_customer_enrollment(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_row control.approved_enrollments%ROWTYPE; v_actor uuid; v_session uuid;
BEGIN
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO v_row FROM control.approved_enrollments
 WHERE request_id=p_request AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND OR v_row.staged_at IS NOT NULL THEN RETURN false; END IF;
 IF v_row.cancelled_at IS NOT NULL THEN RETURN v_row.cancelled_by=v_actor AND v_row.cancelled_session_id IS NOT NULL; END IF;
 UPDATE control.approved_enrollments SET cancelled_at=clock_timestamp(),cancelled_by=v_actor,cancelled_session_id=v_session WHERE request_id=p_request;
 RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION control.approve_customer_enrollment(uuid,uuid,text,text,text,text,text),
 control.cancel_customer_enrollment(uuid,uuid,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.approve_customer_enrollment(uuid,uuid,text,text,text,text,text),
 control.cancel_customer_enrollment(uuid,uuid,text,text,text) TO platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (12,'session_bound_enrollment_approval');
\endif
COMMIT;
