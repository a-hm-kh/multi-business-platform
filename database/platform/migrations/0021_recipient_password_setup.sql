-- One-shot replacement of the discarded temporary credential with a
-- recipient-supplied secret in the disposable supervised setup flow.
-- No activation, recipient identity claim, or operational endpoint.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=21 AND name='recipient_password_setup') AS already_applied \gset
\if :already_applied
\echo 'Migration 0021 already applied.'
\else
CREATE TABLE control.recipient_password_setups (
 request_id uuid PRIMARY KEY REFERENCES control.independent_handoff_attestations(request_id) ON DELETE RESTRICT,
 started_at timestamptz NOT NULL,
 started_session_id uuid NOT NULL REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 observed_at timestamptz,
 provider_credential_id uuid UNIQUE,
 CHECK ((observed_at IS NULL AND provider_credential_id IS NULL) OR
 (observed_at IS NOT NULL AND provider_credential_id IS NOT NULL
 AND provider_credential_id<>'00000000-0000-0000-0000-000000000000' AND observed_at>=started_at))
);
REVOKE ALL ON TABLE control.recipient_password_setups FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- The same independently attesting verifier must be currently eligible.
-- Both local actors, original deadlines and exact staged identity rechecked.
CREATE FUNCTION control.resolve_recipient_password_nonce(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_actor uuid; v_session uuid;
BEGIN
 v_nonce:=control.resolve_independent_handoff_nonce(p_request,p_org,p_issuer,p_subject,p_sid);
 IF v_nonce IS NULL THEN RETURN NULL; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_issuer,p_subject,p_sid,p_org);
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM 1 FROM control.independent_handoff_attestations
 WHERE request_id=p_request AND organization_id=p_org AND verifier_account_id=v_actor
 AND verifier_session_id=v_session FOR SHARE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN v_nonce;
END
$fn$;

CREATE FUNCTION control.begin_recipient_password_setup(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_nonce uuid,p_provider_subject uuid,p_credential uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_actor uuid; v_session uuid; v_now timestamptz;
BEGIN
 IF p_nonce IS NULL OR p_provider_subject IS NULL OR p_credential IS NULL THEN RETURN false; END IF;
 v_nonce:=control.resolve_recipient_password_nonce(p_request,p_org,p_issuer,p_subject,p_sid);
 IF v_nonce IS NULL OR v_nonce<>p_nonce THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_issuer,p_subject,p_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 IF NOT EXISTS(SELECT 1 FROM control.provider_enrollment_reservations r
 JOIN control.independent_handoff_attestations a ON a.request_id=r.request_id
 JOIN control.initial_credential_writes w ON w.request_id=r.request_id
 JOIN control.recipient_handoff_challenges h ON h.request_id=r.request_id
 WHERE r.request_id=p_request AND r.organization_id=p_org AND r.provider_subject=p_provider_subject
 AND a.credential_id=p_credential AND w.provider_credential_id=p_credential
 AND a.verifier_session_id=v_session AND h.expires_at>v_now AND r.expires_at>v_now)
 THEN RETURN false; END IF;
 INSERT INTO control.recipient_password_setups(request_id,started_at,started_session_id)
 VALUES(p_request,v_now,v_session) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END
$fn$;

-- Positive observation of the exact resulting credential only. Keycloak may
-- retain the existing credential ID on update; metadata is not login proof.
CREATE FUNCTION control.observe_recipient_password_setup(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_nonce uuid,p_provider_subject uuid,p_credential uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_actor uuid; v_session uuid; v_now timestamptz;
BEGIN
 IF p_nonce IS NULL OR p_provider_subject IS NULL OR p_credential IS NULL
 OR p_credential='00000000-0000-0000-0000-000000000000' THEN RETURN false; END IF;
 v_nonce:=control.resolve_recipient_password_nonce(p_request,p_org,p_issuer,p_subject,p_sid);
 IF v_nonce IS NULL OR v_nonce<>p_nonce THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_issuer,p_subject,p_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 IF NOT EXISTS(SELECT 1 FROM control.provider_enrollment_reservations r
 JOIN control.recipient_handoff_challenges h ON h.request_id=r.request_id
 WHERE r.request_id=p_request AND r.organization_id=p_org AND r.provider_subject=p_provider_subject
 AND h.expires_at>v_now AND r.expires_at>v_now)
 OR EXISTS(SELECT 1 FROM control.initial_credential_writes WHERE provider_credential_id=p_credential AND request_id<>p_request)
 THEN RETURN false; END IF;
 BEGIN
  UPDATE control.recipient_password_setups SET observed_at=v_now,provider_credential_id=p_credential
  WHERE request_id=p_request AND started_session_id=v_session AND observed_at IS NULL;
  RETURN FOUND;
 EXCEPTION WHEN unique_violation THEN RETURN false;
 END;
END
$fn$;
REVOKE ALL ON FUNCTION control.resolve_recipient_password_nonce(uuid,uuid,text,text,text),
 control.begin_recipient_password_setup(uuid,uuid,text,text,text,uuid,uuid,uuid),
 control.observe_recipient_password_setup(uuid,uuid,text,text,text,uuid,uuid,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (21,'recipient_password_setup');
\endif
COMMIT;
