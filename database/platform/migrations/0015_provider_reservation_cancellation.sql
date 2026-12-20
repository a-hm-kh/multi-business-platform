-- Irreversible reservation cancellation, including unbound provider writes.
-- Preserve disabled external accounts for read-only reconciliation; no deletion.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=15 AND name='provider_reservation_cancellation') AS already_applied \gset
\if :already_applied
\echo 'Migration 0015 already applied.'
\else
ALTER TABLE control.provider_enrollment_reservations
 ADD COLUMN cancelled_at timestamptz,
 ADD COLUMN cancelled_by uuid,
 ADD COLUMN cancelled_session_id uuid REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 ADD CONSTRAINT fk_reservation_cancel_actor FOREIGN KEY(cancelled_by,organization_id)
 REFERENCES control.identity_accounts(id,organization_id) ON DELETE RESTRICT,
 ADD CONSTRAINT ck_reservation_cancellation CHECK (
 (cancelled_at IS NULL AND cancelled_by IS NULL AND cancelled_session_id IS NULL) OR
 (cancelled_at IS NOT NULL AND cancelled_by IS NOT NULL AND cancelled_session_id IS NOT NULL
 AND cancelled_at>=reserved_at AND (bound_at IS NULL OR cancelled_at>=bound_at)));

-- Preserve prior committed cancellation evidence for already-bound reservations.
UPDATE control.provider_enrollment_reservations r
 SET cancelled_at=a.cancelled_at,cancelled_by=a.cancelled_by,cancelled_session_id=a.cancelled_session_id
 FROM control.approved_enrollments a WHERE r.approval_request_id=a.request_id
 AND a.cancelled_at IS NOT NULL AND a.cancelled_session_id IS NOT NULL;

-- Resolve current local authorization; the server additionally verifies MFA
-- and provider liveness. Cancel is allowed after expiry but not after staging.
-- Return the existing nonce only to the trusted server for read-only inspection.
CREATE FUNCTION control.cancel_provider_enrollment(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_row control.provider_enrollment_reservations%ROWTYPE;
 v_approval control.approved_enrollments%ROWTYPE; v_now timestamptz;
BEGIN
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_request::text,52402));
 SELECT * INTO v_row FROM control.provider_enrollment_reservations
 WHERE request_id=p_request AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND OR v_row.issuer IS DISTINCT FROM p_actor_issuer COLLATE "C" THEN RETURN NULL; END IF;
 IF v_row.approval_request_id IS NOT NULL THEN
  SELECT * INTO v_approval FROM control.approved_enrollments WHERE request_id=v_row.approval_request_id
   AND organization_id=p_org FOR UPDATE;
  IF NOT FOUND OR v_approval.staged_at IS NOT NULL OR v_approval.activated_at IS NOT NULL
   OR v_approval.target_issuer IS DISTINCT FROM v_row.issuer
   OR v_approval.target_subject IS DISTINCT FROM v_row.provider_subject::text THEN RETURN NULL; END IF;
  IF v_approval.cancelled_at IS DISTINCT FROM v_row.cancelled_at
   OR v_approval.cancelled_by IS DISTINCT FROM v_row.cancelled_by
   OR v_approval.cancelled_session_id IS DISTINCT FROM v_row.cancelled_session_id THEN RETURN NULL; END IF;
 END IF;
 IF v_row.cancelled_at IS NOT NULL THEN
  IF v_row.cancelled_by=v_actor THEN RETURN v_row.ownership_nonce; END IF;
  RETURN NULL;
 END IF;
 v_now:=clock_timestamp();
 IF v_row.approval_request_id IS NOT NULL THEN
  UPDATE control.approved_enrollments SET cancelled_at=v_now,cancelled_by=v_actor,cancelled_session_id=v_session
   WHERE request_id=v_row.approval_request_id;
 END IF;
 UPDATE control.provider_enrollment_reservations SET cancelled_at=v_now,cancelled_by=v_actor,cancelled_session_id=v_session
  WHERE request_id=p_request;
 RETURN v_row.ownership_nonce;
END
$fn$;
CREATE OR REPLACE FUNCTION control.reserve_provider_enrollment(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_row control.provider_enrollment_reservations%ROWTYPE; v_now timestamptz;
BEGIN
 IF p_request IS NULL OR p_request='00000000-0000-0000-0000-000000000000' THEN RETURN NULL; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_request::text,52402));
 SELECT * INTO v_row FROM control.provider_enrollment_reservations WHERE request_id=p_request FOR UPDATE;
 IF FOUND THEN
  IF v_row.organization_id=p_org AND v_row.reserved_by=v_actor AND v_row.issuer=p_actor_issuer COLLATE "C"
   AND v_row.cancelled_at IS NULL AND v_row.expires_at>clock_timestamp() AND NOT EXISTS (
    SELECT 1 FROM control.approved_enrollments WHERE request_id=p_request AND (cancelled_at IS NOT NULL OR staged_at IS NOT NULL))
  THEN RETURN v_row.ownership_nonce; END IF;
  RETURN NULL;
 END IF;
 IF EXISTS (SELECT 1 FROM control.approved_enrollments WHERE request_id=p_request) THEN RETURN NULL; END IF;
 v_now:=clock_timestamp();
 INSERT INTO control.provider_enrollment_reservations(request_id,organization_id,ownership_nonce,issuer,reserved_by,reserved_session_id,reserved_at,expires_at)
 VALUES(p_request,p_org,gen_random_uuid(),p_actor_issuer,v_actor,v_session,v_now,v_now+interval '24 hours')
 RETURNING ownership_nonce INTO v_row.ownership_nonce;
 RETURN v_row.ownership_nonce;
END
$fn$;

CREATE OR REPLACE FUNCTION control.bind_provider_enrollment(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text,p_nonce uuid,p_provider_subject uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_row control.provider_enrollment_reservations%ROWTYPE; v_now timestamptz;
BEGIN
 IF p_nonce IS NULL OR p_provider_subject IS NULL OR p_provider_subject='00000000-0000-0000-0000-000000000000' THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_request::text,52402));
 SELECT * INTO v_row FROM control.provider_enrollment_reservations WHERE request_id=p_request AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND OR v_row.reserved_by<>v_actor OR v_row.issuer<>p_actor_issuer COLLATE "C" OR v_row.ownership_nonce<>p_nonce
 OR v_row.cancelled_at IS NOT NULL OR v_row.expires_at<=clock_timestamp() THEN RETURN false; END IF;
 IF v_row.provider_subject IS NOT NULL THEN
  RETURN v_row.provider_subject=p_provider_subject AND EXISTS (
   SELECT 1 FROM control.approved_enrollments a WHERE a.request_id=p_request AND a.organization_id=p_org
   AND a.target_issuer=v_row.issuer AND a.target_subject=p_provider_subject::text AND a.approved_by=v_actor
   AND a.approved_session_id=v_row.bound_session_id AND a.cancelled_at IS NULL AND a.staged_at IS NULL
   AND a.expires_at=v_row.expires_at FOR SHARE);
 END IF;
 -- An existing mapping or approval cannot be adopted. Competing reservations
 -- for the same provider subject serialize at the unique constraint.
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(v_row.issuer,p_provider_subject::text)::text,52403));
 IF EXISTS (SELECT 1 FROM control.external_identities WHERE issuer=v_row.issuer AND subject=p_provider_subject::text)
 OR EXISTS (SELECT 1 FROM control.approved_enrollments WHERE target_issuer=v_row.issuer AND target_subject=p_provider_subject::text)
 THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 IF v_now>=v_row.expires_at THEN RETURN false; END IF;
 BEGIN
  INSERT INTO control.approved_enrollments(request_id,organization_id,approved_by,approved_at,expires_at,target_issuer,target_subject,approved_session_id)
  VALUES(p_request,p_org,v_actor,v_now,v_row.expires_at,v_row.issuer,p_provider_subject::text,v_session);
  UPDATE control.provider_enrollment_reservations SET provider_subject=p_provider_subject,bound_at=v_now,
   bound_session_id=v_session,approval_request_id=p_request WHERE request_id=p_request;
 EXCEPTION WHEN unique_violation THEN RETURN false;
 END;
 RETURN true;
END
$fn$;

CREATE OR REPLACE FUNCTION control.cancel_customer_enrollment(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_row control.approved_enrollments%ROWTYPE; v_actor uuid; v_session uuid;
BEGIN
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_request::text,52402));
 IF EXISTS (SELECT 1 FROM control.provider_enrollment_reservations WHERE request_id=p_request) THEN
  RETURN control.cancel_provider_enrollment(p_request,p_org,p_actor_issuer,p_actor_subject,p_actor_sid) IS NOT NULL;
 END IF;
 SELECT * INTO v_row FROM control.approved_enrollments
 WHERE request_id=p_request AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND OR v_row.staged_at IS NOT NULL THEN RETURN false; END IF;
 IF v_row.cancelled_at IS NOT NULL THEN RETURN v_row.cancelled_by=v_actor AND v_row.cancelled_session_id IS NOT NULL; END IF;
 UPDATE control.approved_enrollments SET cancelled_at=clock_timestamp(),cancelled_by=v_actor,cancelled_session_id=v_session WHERE request_id=p_request;
 RETURN true;
END
$fn$;

REVOKE ALL ON FUNCTION control.cancel_provider_enrollment(uuid,uuid,text,text,text)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (15,'provider_reservation_cancellation');
\endif
COMMIT;
