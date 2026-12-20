-- Record exact fresh target login only after controlled provider enablement.
-- This evidence alone does not authorize business access or local activation.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=23 AND name='verified_target_login') AS already_applied \gset
\if :already_applied
\echo 'Migration 0023 already applied.'
\else
CREATE TABLE control.verified_target_logins (
 request_id uuid PRIMARY KEY REFERENCES control.provider_enablements(request_id) ON DELETE RESTRICT,
 provider_session_id text COLLATE "C" NOT NULL CHECK(char_length(provider_session_id) BETWEEN 1 AND 512 AND btrim(provider_session_id)<>''),
 authenticated_at timestamptz NOT NULL,
 observed_at timestamptz NOT NULL CHECK(observed_at>=authenticated_at AND observed_at<authenticated_at+interval '5 minutes'),
 credential_id uuid NOT NULL REFERENCES control.recipient_password_setups(provider_credential_id) ON DELETE RESTRICT
);
REVOKE ALL ON TABLE control.verified_target_logins FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- The target is not an approver. Recheck the previously enabling verifier's
-- exact local session and all previous inactive-target/approval/grant gates.
-- Provider liveness and signed authentication time are checked by trusted code.
CREATE FUNCTION control.resolve_verified_target_nonce(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_binding control.customer_session_bindings%ROWTYPE; v_session uuid; v_nonce uuid; v_now timestamptz;
BEGIN
 IF p_request IS NULL OR p_org IS NULL OR p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_auth IS NULL
 OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR btrim(p_issuer)=''
 OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject)=''
 OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)='' THEN RETURN NULL; END IF;
 v_now:=clock_timestamp();
 IF p_auth>v_now OR p_auth<=v_now-interval '5 minutes' THEN RETURN NULL; END IF;
 -- Serialize with verified provider logout for this exact target session.
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52401));
 IF EXISTS(SELECT 1 FROM control.provider_session_logout_barriers
 WHERE issuer=p_issuer AND subject=p_subject AND provider_session_id=p_sid) THEN RETURN NULL; END IF;
 SELECT e.started_session_id INTO v_session
 FROM control.provider_enablements e JOIN control.provider_enrollment_reservations r ON r.request_id=e.request_id
 WHERE e.request_id=p_request AND r.organization_id=p_org AND r.issuer=p_issuer COLLATE "C"
 AND r.provider_subject::text=p_subject COLLATE "C" AND e.observed_at IS NOT NULL
 -- Provider auth_time has one-second resolution.
 AND p_auth>=date_trunc('second',e.observed_at);
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT * INTO v_binding FROM control.customer_session_bindings WHERE session_id=v_session;
 IF NOT FOUND THEN RETURN NULL; END IF;
 v_nonce:=control.resolve_provider_enablement_nonce(p_request,p_org,v_binding.issuer,v_binding.subject,v_binding.provider_session_id);
 IF v_nonce IS NULL THEN RETURN NULL; END IF;
 PERFORM 1 FROM control.provider_enablements WHERE request_id=p_request AND started_session_id=v_session
 AND observed_at IS NOT NULL AND p_auth>=date_trunc('second',observed_at) FOR SHARE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN v_nonce;
END
$fn$;

CREATE FUNCTION control.record_verified_target_login(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_nonce uuid,p_credential uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_now timestamptz;
BEGIN
 IF p_nonce IS NULL OR p_credential IS NULL THEN RETURN false; END IF;
 v_nonce:=control.resolve_verified_target_nonce(p_request,p_org,p_issuer,p_subject,p_sid,p_auth);
 IF v_nonce IS NULL OR v_nonce<>p_nonce THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 IF p_auth>v_now OR p_auth<=v_now-interval '5 minutes' OR NOT EXISTS(
 SELECT 1 FROM control.provider_enrollment_reservations r
 JOIN control.provider_enablements e ON e.request_id=r.request_id
 JOIN control.recipient_password_setups p ON p.request_id=r.request_id
 JOIN control.recipient_handoff_challenges h ON h.request_id=r.request_id
 WHERE r.request_id=p_request AND r.organization_id=p_org AND r.issuer=p_issuer COLLATE "C"
 AND r.provider_subject::text=p_subject COLLATE "C" AND p.provider_credential_id=p_credential
 AND e.observed_at IS NOT NULL AND p_auth>=date_trunc('second',e.observed_at)
 AND h.expires_at>v_now AND r.expires_at>v_now)
 THEN RETURN false; END IF;
 INSERT INTO control.verified_target_logins(request_id,provider_session_id,authenticated_at,observed_at,credential_id)
 VALUES(p_request,p_sid,p_auth,v_now,p_credential) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END
$fn$;
REVOKE ALL ON FUNCTION control.resolve_verified_target_nonce(uuid,uuid,text,text,text,timestamptz),
 control.record_verified_target_login(uuid,uuid,text,text,text,timestamptz,uuid,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (23,'verified_target_login');
\endif
COMMIT;
