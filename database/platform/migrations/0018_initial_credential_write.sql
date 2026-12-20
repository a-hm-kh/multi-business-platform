-- One-shot initial credential write intent and observed completion.
-- A claimed authorization is not proof of recipient identity or delivery.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=18 AND name='initial_credential_write') AS already_applied \gset
\if :already_applied
\echo 'Migration 0018 already applied.'
\else
CREATE TABLE control.initial_credential_writes (
 request_id uuid PRIMARY KEY REFERENCES control.credential_setup_authorizations(request_id) ON DELETE RESTRICT,
 started_at timestamptz NOT NULL,
 started_session_id uuid NOT NULL REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 observed_at timestamptz,
 observed_session_id uuid REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 provider_credential_id uuid,
 UNIQUE(provider_credential_id),
 CHECK ((observed_at IS NULL AND observed_session_id IS NULL AND provider_credential_id IS NULL) OR
 (observed_at IS NOT NULL AND observed_session_id IS NOT NULL AND provider_credential_id IS NOT NULL
 AND provider_credential_id<>'00000000-0000-0000-0000-000000000000' AND observed_at>=started_at))
);
REVOKE ALL ON TABLE control.initial_credential_writes FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Same current MFA actor/session that claimed the exact digest. Reserve a
-- single dispatch before the network call. No automatic retry of a write,
-- including when a process exits or a provider response is lost.
CREATE FUNCTION control.begin_initial_credential_write(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text,p_nonce uuid,p_provider_subject uuid,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_r control.provider_enrollment_reservations%ROWTYPE;
 v_actor uuid; v_session uuid; v_now timestamptz;
BEGIN
 IF p_nonce IS NULL OR p_provider_subject IS NULL OR p_digest IS NULL OR octet_length(p_digest)<>32 THEN RETURN false; END IF;
 v_nonce:=control.resolve_credential_setup_nonce(p_request,p_org,p_actor_issuer,p_actor_subject,p_actor_sid);
 IF v_nonce IS NULL OR v_nonce<>p_nonce THEN RETURN false; END IF;
 SELECT * INTO v_r FROM control.provider_enrollment_reservations WHERE request_id=p_request;
 IF v_r.provider_subject IS DISTINCT FROM p_provider_subject THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 IF NOT EXISTS(SELECT 1 FROM control.credential_setup_authorizations
 WHERE request_id=p_request AND token_digest=p_digest AND claimed_at IS NOT NULL
 AND claimed_session_id=v_session AND expires_at>v_now FOR SHARE)
 OR v_r.expires_at<=v_now THEN RETURN false; END IF;
 INSERT INTO control.initial_credential_writes(request_id,started_at,started_session_id)
 VALUES(p_request,v_now,v_session) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END
$fn$;

-- Record positive readback only, never infer success from a timeout, a password
-- reset acknowledgement alone, or a credential ID supplied by an end user.
CREATE FUNCTION control.observe_initial_credential_write(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text,p_nonce uuid,p_provider_subject uuid,p_digest bytea,p_credential uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_r control.provider_enrollment_reservations%ROWTYPE;
 v_actor uuid; v_session uuid; v_now timestamptz;
BEGIN
 IF p_nonce IS NULL OR p_provider_subject IS NULL OR p_digest IS NULL OR octet_length(p_digest)<>32
 OR p_credential IS NULL OR p_credential='00000000-0000-0000-0000-000000000000' THEN RETURN false; END IF;
 v_nonce:=control.resolve_credential_setup_nonce(p_request,p_org,p_actor_issuer,p_actor_subject,p_actor_sid);
 IF v_nonce IS NULL OR v_nonce<>p_nonce THEN RETURN false; END IF;
 SELECT * INTO v_r FROM control.provider_enrollment_reservations WHERE request_id=p_request;
 IF v_r.provider_subject IS DISTINCT FROM p_provider_subject THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 IF NOT EXISTS(SELECT 1 FROM control.credential_setup_authorizations
 WHERE request_id=p_request AND token_digest=p_digest AND claimed_at IS NOT NULL
 AND claimed_session_id=v_session AND expires_at>v_now FOR SHARE)
 OR v_r.expires_at<=v_now THEN RETURN false; END IF;
 BEGIN
  UPDATE control.initial_credential_writes SET observed_at=v_now,observed_session_id=v_session,provider_credential_id=p_credential
  WHERE request_id=p_request AND started_session_id=v_session AND observed_at IS NULL;
  RETURN FOUND;
 EXCEPTION WHEN unique_violation THEN RETURN false;
 END;
END
$fn$;
REVOKE ALL ON FUNCTION control.begin_initial_credential_write(uuid,uuid,text,text,text,uuid,uuid,bytea),
 control.observe_initial_credential_write(uuid,uuid,text,text,text,uuid,uuid,bytea,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (18,'initial_credential_write');
\endif
COMMIT;
