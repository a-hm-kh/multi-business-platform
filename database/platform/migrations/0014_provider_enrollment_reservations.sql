-- Durable intent before provider creation, then exact subject binding.
-- No provider call in a database transaction and no public operation.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=14 AND name='provider_enrollment_reservations') AS already_applied \gset
\if :already_applied
\echo 'Migration 0014 already applied.'
\else
CREATE TABLE control.provider_enrollment_reservations (
 request_id uuid PRIMARY KEY CHECK (request_id<>'00000000-0000-0000-0000-000000000000'),
 organization_id uuid NOT NULL REFERENCES control.organizations(id) ON DELETE RESTRICT,
 ownership_nonce uuid NOT NULL UNIQUE CHECK (ownership_nonce<>'00000000-0000-0000-0000-000000000000'),
 issuer text COLLATE "C" NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 512 AND issuer ~ '[^[:space:]]' AND issuer !~ '[[:cntrl:]]'),
 reserved_by uuid NOT NULL,
 reserved_session_id uuid NOT NULL REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 reserved_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK (expires_at>reserved_at),
 provider_subject uuid,
 bound_at timestamptz,
 bound_session_id uuid REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 approval_request_id uuid UNIQUE REFERENCES control.approved_enrollments(request_id) ON DELETE RESTRICT,
 FOREIGN KEY (reserved_by,organization_id) REFERENCES control.identity_accounts(id,organization_id) ON DELETE RESTRICT,
 UNIQUE (issuer,provider_subject),
 CHECK ((provider_subject IS NULL AND bound_at IS NULL AND bound_session_id IS NULL AND approval_request_id IS NULL)
 OR (provider_subject IS NOT NULL AND provider_subject<>'00000000-0000-0000-0000-000000000000'
 AND bound_at IS NOT NULL AND bound_at>=reserved_at AND bound_at<expires_at
 AND bound_session_id IS NOT NULL AND approval_request_id IS NOT NULL AND approval_request_id=request_id))
);
REVOKE ALL ON TABLE control.provider_enrollment_reservations FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Reserve once under a verified actor's current scoped grant. A retry retrieves
-- the original random nonce, never extends expiry or silently changes actor.
-- Caller must verify recent MFA and live provider state before this SQL.
CREATE FUNCTION control.reserve_provider_enrollment(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text)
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
   AND v_row.expires_at>clock_timestamp() AND NOT EXISTS (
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

-- Trusted coordinator attests exact disabled provider readback from the same
-- persisted reservation. A UUID alone is NOT provider ownership proof.
-- Commit the binding and approval together, retaining the original deadline.
CREATE FUNCTION control.bind_provider_enrollment(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text,p_nonce uuid,p_provider_subject uuid)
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
 OR v_row.expires_at<=clock_timestamp() THEN RETURN false; END IF;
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

CREATE OR REPLACE FUNCTION control.approve_customer_enrollment(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text,p_issuer text,p_subject text)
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
 -- Same request namespace as durable provisioning reservations.
 PERFORM pg_advisory_xact_lock(hashtextextended(p_request::text,52402));
 IF EXISTS (SELECT 1 FROM control.provider_enrollment_reservations WHERE request_id=p_request) THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject)::text,52403));
 IF EXISTS (SELECT 1 FROM control.provider_enrollment_reservations WHERE issuer=p_issuer COLLATE "C" AND provider_subject::text=p_subject COLLATE "C") THEN RETURN false; END IF;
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

REVOKE ALL ON FUNCTION control.reserve_provider_enrollment(uuid,uuid,text,text,text),
 control.bind_provider_enrollment(uuid,uuid,text,text,text,uuid,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (14,'provider_enrollment_reservations');
\endif
COMMIT;
