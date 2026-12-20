-- Supervised recipient handoff challenge. No recipient identity is inferred
-- from token possession alone; a current authorized approver must attest
-- a separately verified handoff. No password delivery or activation.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=19 AND name='recipient_handoff_challenge') AS already_applied \gset
\if :already_applied
\echo 'Migration 0019 already applied.'
\else
CREATE TABLE control.recipient_handoff_challenges (
 request_id uuid PRIMARY KEY REFERENCES control.initial_credential_writes(request_id) ON DELETE RESTRICT,
 challenge_digest bytea NOT NULL UNIQUE CHECK(octet_length(challenge_digest)=32),
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '15 minutes'),
 issued_session_id uuid NOT NULL REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 confirmed_at timestamptz,
 confirmed_session_id uuid REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 CHECK ((confirmed_at IS NULL AND confirmed_session_id IS NULL) OR
 (confirmed_at IS NOT NULL AND confirmed_session_id IS NOT NULL AND confirmed_at>=issued_at AND confirmed_at<expires_at))
);
REVOKE ALL ON TABLE control.recipient_handoff_challenges FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Reuse the exact current original approver and inactive account guard.
-- Only a previously observed initial credential can enter this transition.
CREATE FUNCTION control.resolve_recipient_handoff_nonce(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid;
BEGIN
 v_nonce:=control.resolve_credential_setup_nonce(p_request,p_org,p_actor_issuer,p_actor_subject,p_actor_sid);
 IF v_nonce IS NULL THEN RETURN NULL; END IF;
 PERFORM 1 FROM control.initial_credential_writes WHERE request_id=p_request
 AND observed_at IS NOT NULL AND provider_credential_id IS NOT NULL FOR SHARE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN v_nonce;
END
$fn$;

-- Server generates a new 256-bit handoff secret. The trusted actor must
-- check recipient identity separately before transferring it. Only digest
-- and session evidence are persisted. No automatic reissue.
CREATE FUNCTION control.issue_recipient_handoff(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text,p_nonce uuid,p_provider_subject uuid,p_credential uuid,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_r control.provider_enrollment_reservations%ROWTYPE;
 v_actor uuid; v_session uuid; v_now timestamptz; v_expiry timestamptz;
BEGIN
 IF p_nonce IS NULL OR p_provider_subject IS NULL OR p_credential IS NULL OR p_digest IS NULL OR octet_length(p_digest)<>32 THEN RETURN false; END IF;
 v_nonce:=control.resolve_recipient_handoff_nonce(p_request,p_org,p_actor_issuer,p_actor_subject,p_actor_sid);
 IF v_nonce IS NULL OR v_nonce<>p_nonce THEN RETURN false; END IF;
 SELECT * INTO v_r FROM control.provider_enrollment_reservations WHERE request_id=p_request;
 IF v_r.provider_subject IS DISTINCT FROM p_provider_subject THEN RETURN false; END IF;
 IF NOT EXISTS(SELECT 1 FROM control.initial_credential_writes WHERE request_id=p_request
 AND observed_at IS NOT NULL AND provider_credential_id=p_credential) THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 v_now:=clock_timestamp(); v_expiry:=least(v_r.expires_at,v_now+interval '15 minutes');
 IF v_expiry<=v_now THEN RETURN false; END IF;
 INSERT INTO control.recipient_handoff_challenges(request_id,challenge_digest,issued_at,expires_at,issued_session_id)
 VALUES(p_request,p_digest,v_now,v_expiry,v_session) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END
$fn$;

-- Confirmation is an internal supervised handoff attestation, NOT proof
-- of identity by itself. The caller must receive the challenge back through
-- an independently verified recipient channel. Require the issuing session.
CREATE FUNCTION control.confirm_recipient_handoff(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text,p_nonce uuid,p_provider_subject uuid,p_credential uuid,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_r control.provider_enrollment_reservations%ROWTYPE;
 v_actor uuid; v_session uuid; v_now timestamptz;
BEGIN
 IF p_nonce IS NULL OR p_provider_subject IS NULL OR p_credential IS NULL OR p_digest IS NULL OR octet_length(p_digest)<>32 THEN RETURN false; END IF;
 v_nonce:=control.resolve_recipient_handoff_nonce(p_request,p_org,p_actor_issuer,p_actor_subject,p_actor_sid);
 IF v_nonce IS NULL OR v_nonce<>p_nonce THEN RETURN false; END IF;
 SELECT * INTO v_r FROM control.provider_enrollment_reservations WHERE request_id=p_request;
 IF v_r.provider_subject IS DISTINCT FROM p_provider_subject THEN RETURN false; END IF;
 IF NOT EXISTS(SELECT 1 FROM control.initial_credential_writes WHERE request_id=p_request
 AND observed_at IS NOT NULL AND provider_credential_id=p_credential) THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 IF v_r.expires_at<=v_now THEN RETURN false; END IF;
 UPDATE control.recipient_handoff_challenges SET confirmed_at=v_now,confirmed_session_id=v_session
 WHERE request_id=p_request AND challenge_digest=p_digest AND issued_session_id=v_session
 AND confirmed_at IS NULL AND expires_at>v_now;
 RETURN FOUND;
END
$fn$;
REVOKE ALL ON FUNCTION control.resolve_recipient_handoff_nonce(uuid,uuid,text,text,text),
 control.issue_recipient_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid,bytea),
 control.confirm_recipient_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid,bytea)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (19,'recipient_handoff_challenge');
\endif
COMMIT;
