-- Bind approval to the intended provider identity before staging. No public API.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=11 AND name='bound_enrollment_approval') AS already_applied \gset
\if :already_applied
\echo 'Migration 0011 already applied.'
\else
ALTER TABLE control.approved_enrollments ADD COLUMN target_issuer text COLLATE "C",
 ADD COLUMN target_subject text COLLATE "C";
ALTER TABLE control.approved_enrollments ADD CONSTRAINT ck_enrollment_target_pair CHECK (
 (target_issuer IS NULL AND target_subject IS NULL) OR
 (target_issuer IS NOT NULL AND target_subject IS NOT NULL
 AND char_length(target_issuer) BETWEEN 1 AND 512 AND char_length(target_subject) BETWEEN 1 AND 512
 AND target_issuer ~ '[^[:space:]]' AND target_subject ~ '[^[:space:]]'
 AND target_issuer !~ '[[:cntrl:]]' AND target_subject !~ '[[:cntrl:]]'
 AND (staged_at IS NULL OR (issuer=target_issuer AND subject=target_subject))));
-- Existing approvals lack trusted target evidence. Keep historical records,
-- but never infer a target from the staged identity or allow unbound staging.
CREATE TABLE control.enrollment_approver_grants (
 account_id uuid NOT NULL,
 organization_id uuid NOT NULL,
 granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(account_id,organization_id),
 FOREIGN KEY(account_id,organization_id) REFERENCES control.organization_memberships(account_id,organization_id) ON DELETE RESTRICT
);
REVOKE ALL ON TABLE control.enrollment_approver_grants FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
-- Explicit scoped capability; grant management is not exposed. The trusted
-- future caller must still verify the actor's current session/MFA/authority.
CREATE FUNCTION control.can_approve_enrollment(p_actor uuid,p_org uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 PERFORM 1 FROM control.enrollment_approver_grants g
 JOIN control.identity_accounts a ON a.id=g.account_id AND a.organization_id=g.organization_id
 JOIN control.organization_memberships m ON m.account_id=g.account_id AND m.organization_id=g.organization_id
 JOIN control.organizations o ON o.id=g.organization_id
 WHERE g.account_id=p_actor AND g.organization_id=p_org AND a.is_active AND m.is_active AND o.status='active'
 FOR SHARE OF g,a,m,o;
 RETURN FOUND;
END
$fn$;
REVOKE ALL ON FUNCTION control.can_approve_enrollment(uuid,uuid) FROM PUBLIC;
DROP FUNCTION control.approve_customer_enrollment(uuid,uuid,uuid);
CREATE FUNCTION control.approve_customer_enrollment(p_request uuid,p_org uuid,p_actor uuid,p_issuer text,p_subject text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_now timestamptz; v_row control.approved_enrollments%ROWTYPE;
BEGIN
 IF p_request IS NULL OR p_org IS NULL OR p_actor IS NULL
 OR p_request='00000000-0000-0000-0000-000000000000'
 OR p_org='00000000-0000-0000-0000-000000000000'
 OR p_actor='00000000-0000-0000-0000-000000000000'
 OR p_issuer IS NULL OR p_subject IS NULL
 OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR char_length(p_subject) NOT BETWEEN 1 AND 512
 OR p_issuer !~ '[^[:space:]]' OR p_subject !~ '[^[:space:]]'
 OR p_issuer ~ '[[:cntrl:]]' OR p_subject ~ '[[:cntrl:]]' THEN RETURN false; END IF;
 PERFORM 1 FROM control.organizations WHERE id=p_org AND status='active' FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 IF NOT control.can_approve_enrollment(p_actor,p_org) THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 -- 24 hours is a conservative development limit, not a final invitation policy.
 INSERT INTO control.approved_enrollments(request_id,organization_id,approved_by,approved_at,expires_at,target_issuer,target_subject)
 VALUES(p_request,p_org,p_actor,v_now,v_now+interval '24 hours',p_issuer,p_subject) ON CONFLICT DO NOTHING;
 SELECT * INTO v_row FROM control.approved_enrollments WHERE request_id=p_request FOR UPDATE;
 RETURN FOUND AND v_row.organization_id=p_org AND v_row.approved_by=p_actor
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
 IF NOT FOUND OR v_row.cancelled_at IS NOT NULL THEN RETURN NULL; END IF;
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
CREATE OR REPLACE FUNCTION control.cancel_customer_enrollment(p_request uuid,p_org uuid,p_actor uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_row control.approved_enrollments%ROWTYPE;
BEGIN
 IF p_actor IS NULL OR p_actor='00000000-0000-0000-0000-000000000000' THEN RETURN false; END IF;
 IF NOT control.can_approve_enrollment(p_actor,p_org) THEN RETURN false; END IF;
 SELECT * INTO v_row FROM control.approved_enrollments
 WHERE request_id=p_request AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND OR v_row.staged_at IS NOT NULL THEN RETURN false; END IF;
 IF v_row.cancelled_at IS NOT NULL THEN RETURN v_row.cancelled_by=p_actor; END IF;
 UPDATE control.approved_enrollments SET cancelled_at=clock_timestamp(),cancelled_by=p_actor WHERE request_id=p_request;
 RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION control.approve_customer_enrollment(uuid,uuid,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.approve_customer_enrollment(uuid,uuid,uuid,text,text) TO platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (11,'bound_enrollment_approval');
\endif
COMMIT;
