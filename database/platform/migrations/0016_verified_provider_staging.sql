-- Stage provider-backed enrollments while the exact provider account is disabled.
-- No target login, credential issue, provider enablement or operational session.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=16 AND name='verified_provider_staging') AS already_applied \gset
\if :already_applied
\echo 'Migration 0016 already applied.'
\else
ALTER TABLE control.provider_enrollment_reservations
 ADD COLUMN staged_at timestamptz,
 ADD COLUMN staged_by uuid,
 ADD COLUMN staged_session_id uuid REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 ADD CONSTRAINT fk_reservation_stage_actor FOREIGN KEY(staged_by,organization_id)
 REFERENCES control.identity_accounts(id,organization_id) ON DELETE RESTRICT,
 ADD CONSTRAINT ck_reservation_stage CHECK (
 (staged_at IS NULL AND staged_by IS NULL AND staged_session_id IS NULL) OR
 (staged_at IS NOT NULL AND staged_by IS NOT NULL AND staged_session_id IS NOT NULL
 AND bound_at IS NOT NULL AND staged_at>=bound_at AND staged_at<expires_at AND cancelled_at IS NULL
 AND staged_by=reserved_by));

-- Shared inactive-only transition, private to owner-defined functions.
CREATE FUNCTION control.stage_enrollment_inactive_core(p_request uuid,p_org uuid,p_issuer text,p_subject text)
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

REVOKE ALL ON FUNCTION control.stage_enrollment_inactive_core(uuid,uuid,text,text)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Retain the prior legacy fixture capability, but never let a target-token
-- staging path bypass the exact disabled-account readback for reservations.
CREATE OR REPLACE FUNCTION control.stage_customer_enrollment(p_request uuid,p_org uuid,p_issuer text,p_subject text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 PERFORM 1 FROM control.organizations WHERE id=p_org AND status='active' FOR SHARE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_request::text,52402));
 IF EXISTS (SELECT 1 FROM control.provider_enrollment_reservations WHERE request_id=p_request) THEN RETURN NULL; END IF;
 RETURN control.stage_enrollment_inactive_core(p_request,p_org,p_issuer,p_subject);
END
$fn$;

-- Server-side lookup: only current, scoped original approver can retrieve
-- the committed nonce for read-only provider inspection. No public grants.
-- Already staged without this audit (legacy fixture state) is not adopted.
CREATE FUNCTION control.resolve_provider_staging_nonce(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_r control.provider_enrollment_reservations%ROWTYPE;
 v_a control.approved_enrollments%ROWTYPE;
BEGIN
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_request::text,52402));
 SELECT * INTO v_r FROM control.provider_enrollment_reservations WHERE request_id=p_request AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND OR v_r.reserved_by<>v_actor OR v_r.issuer IS DISTINCT FROM p_actor_issuer COLLATE "C"
 OR v_r.cancelled_at IS NOT NULL OR v_r.provider_subject IS NULL OR v_r.expires_at<=clock_timestamp()
 THEN RETURN NULL; END IF;
 SELECT * INTO v_a FROM control.approved_enrollments WHERE request_id=v_r.approval_request_id AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND OR v_a.cancelled_at IS NOT NULL OR v_a.activated_at IS NOT NULL
 OR v_a.approved_by<>v_actor OR v_a.approved_session_id IS DISTINCT FROM v_r.bound_session_id
 OR v_a.target_issuer IS DISTINCT FROM v_r.issuer OR v_a.target_subject IS DISTINCT FROM v_r.provider_subject::text
 OR v_a.expires_at<>v_r.expires_at OR v_a.staged_at IS DISTINCT FROM v_r.staged_at
 THEN RETURN NULL; END IF;
 RETURN v_r.ownership_nonce;
END
$fn$;

-- Caller must attest exact disabled, credential-free provider readback,
-- after verifying recent MFA and provider liveness. Recheck all SQL gates
-- after external readback; stage and audit commit in the same transaction.
CREATE FUNCTION control.stage_reserved_provider_enrollment(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text,p_nonce uuid,p_provider_subject uuid)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_r control.provider_enrollment_reservations%ROWTYPE;
 v_a control.approved_enrollments%ROWTYPE; v_actor uuid; v_session uuid; v_account uuid;
BEGIN
 IF p_nonce IS NULL OR p_provider_subject IS NULL THEN RETURN NULL; END IF;
 v_nonce:=control.resolve_provider_staging_nonce(p_request,p_org,p_actor_issuer,p_actor_subject,p_actor_sid);
 IF v_nonce IS NULL OR v_nonce<>p_nonce THEN RETURN NULL; END IF;
 SELECT * INTO v_r FROM control.provider_enrollment_reservations WHERE request_id=p_request;
 IF v_r.provider_subject IS DISTINCT FROM p_provider_subject THEN RETURN NULL; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT * INTO v_a FROM control.approved_enrollments WHERE request_id=p_request;
 IF v_r.staged_at IS NOT NULL THEN
  -- Exact read-only retry; cannot re-stage or revive a changed local account.
  PERFORM 1 FROM control.identity_accounts a JOIN control.organization_memberships m
   ON m.account_id=a.id AND m.organization_id=a.organization_id
   JOIN control.external_identities e ON e.account_id=a.id
   WHERE a.id=v_a.account_id AND a.organization_id=p_org AND NOT a.is_active AND NOT m.is_active AND NOT e.is_active
   AND e.issuer=v_r.issuer AND e.subject=v_r.provider_subject::text FOR SHARE OF a,m,e;
  IF NOT FOUND OR v_r.staged_by<>v_actor OR v_a.issuer IS DISTINCT FROM v_r.issuer
   OR v_a.subject IS DISTINCT FROM v_r.provider_subject::text
   OR EXISTS(SELECT 1 FROM control.external_identities WHERE account_id=v_a.account_id
    AND (issuer<>v_r.issuer OR subject<>v_r.provider_subject::text))
   OR EXISTS(SELECT 1 FROM control.customer_sessions WHERE account_id=v_a.account_id)
   OR EXISTS(SELECT 1 FROM control.account_state_audit WHERE account_id=v_a.account_id)
  THEN RETURN NULL; END IF;
  RETURN v_a.account_id;
 END IF;
 v_account:=control.stage_enrollment_inactive_core(p_request,p_org,v_r.issuer,v_r.provider_subject::text);
 IF v_account IS NULL THEN RETURN NULL; END IF;
 UPDATE control.provider_enrollment_reservations SET staged_at=(SELECT staged_at FROM control.approved_enrollments WHERE request_id=p_request),
  staged_by=v_actor,staged_session_id=v_session WHERE request_id=p_request;
 RETURN v_account;
END
$fn$;

REVOKE ALL ON FUNCTION control.resolve_provider_staging_nonce(uuid,uuid,text,text,text),
 control.stage_reserved_provider_enrollment(uuid,uuid,text,text,text,uuid,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE OR REPLACE FUNCTION control.activate_customer_enrollment(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_row control.approved_enrollments%ROWTYPE; v_actor uuid; v_session uuid; v_now timestamptz;
 v_account_active boolean; v_member_active boolean; v_link_active boolean;
BEGIN
 PERFORM 1 FROM control.organizations WHERE id=p_org AND status='active' FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM 1 FROM control.enrollment_activator_grants WHERE account_id=v_actor AND organization_id=p_org FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 -- Provider-backed activation requires a later credential/setup evidence gate.
 PERFORM pg_advisory_xact_lock(hashtextextended(p_request::text,52402));
 IF EXISTS (SELECT 1 FROM control.provider_enrollment_reservations WHERE request_id=p_request) THEN RETURN false; END IF;
 SELECT * INTO v_row FROM control.approved_enrollments WHERE request_id=p_request AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND OR v_row.staged_at IS NULL OR v_row.approved_session_id IS NULL OR v_row.cancelled_at IS NOT NULL
 OR v_row.target_issuer IS DISTINCT FROM v_row.issuer OR v_row.target_subject IS DISTINCT FROM v_row.subject
 OR v_row.target_issuer IS NULL OR v_row.target_subject IS NULL THEN RETURN false; END IF;
 IF NOT control.can_approve_enrollment(v_row.approved_by,p_org) THEN RETURN false; END IF;
 -- Lock the exact account, membership and mapping. No existing identity adoption.
 SELECT is_active INTO v_account_active FROM control.identity_accounts
 WHERE id=v_row.account_id AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT is_active INTO v_member_active FROM control.organization_memberships
 WHERE account_id=v_row.account_id AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT is_active INTO v_link_active FROM control.external_identities
 WHERE account_id=v_row.account_id AND issuer=v_row.issuer AND subject=v_row.subject FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 IF EXISTS (SELECT 1 FROM control.external_identities WHERE account_id=v_row.account_id
 AND (issuer<>v_row.issuer OR subject<>v_row.subject)) THEN RETURN false; END IF;
 -- An exact retry is read-only and cannot reactivate a suspended account.
 IF v_row.activated_at IS NOT NULL THEN
  RETURN v_row.activated_by=v_actor AND v_account_active AND v_member_active AND v_link_active;
 END IF;
 v_now:=clock_timestamp();
 IF v_row.expires_at<=v_now OR v_account_active OR v_member_active OR v_link_active
 OR EXISTS (SELECT 1 FROM control.customer_sessions WHERE account_id=v_row.account_id)
 OR EXISTS (SELECT 1 FROM control.account_state_audit WHERE account_id=v_row.account_id)
 THEN RETURN false; END IF;
 UPDATE control.external_identities SET is_active=true
 WHERE account_id=v_row.account_id AND issuer=v_row.issuer AND subject=v_row.subject;
 UPDATE control.organization_memberships SET is_active=true WHERE account_id=v_row.account_id AND organization_id=p_org;
 UPDATE control.identity_accounts SET is_active=true WHERE id=v_row.account_id AND organization_id=p_org;
 UPDATE control.approved_enrollments SET activated_at=v_now,activated_by=v_actor,activated_session_id=v_session
 WHERE request_id=p_request;
 RETURN true;
END
$fn$;

INSERT INTO control.schema_migrations(version,name) VALUES (16,'verified_provider_staging');
\endif
COMMIT;
