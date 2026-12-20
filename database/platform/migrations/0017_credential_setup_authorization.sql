-- Single-use credential-setup authorization, not a password or login credential.
-- No delivery, credential mutation, provider enablement or activation.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=17 AND name='credential_setup_authorization') AS already_applied \gset
\if :already_applied
\echo 'Migration 0017 already applied.'
\else
CREATE TABLE control.credential_setup_authorizations (
 request_id uuid PRIMARY KEY REFERENCES control.provider_enrollment_reservations(request_id) ON DELETE RESTRICT,
 token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest)=32),
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '15 minutes'),
 issued_session_id uuid NOT NULL REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 claimed_at timestamptz,
 claimed_session_id uuid REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 CHECK ((claimed_at IS NULL AND claimed_session_id IS NULL) OR
 (claimed_at IS NOT NULL AND claimed_session_id IS NOT NULL AND claimed_at>=issued_at AND claimed_at<expires_at))
);
REVOKE ALL ON TABLE control.credential_setup_authorizations FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Reuse exact reservation/approval/actor/deadline validation and additionally
-- require the pristine inactive staged account. No creation by this helper.
CREATE FUNCTION control.resolve_credential_setup_nonce(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_r control.provider_enrollment_reservations%ROWTYPE; v_a control.approved_enrollments%ROWTYPE;
BEGIN
 v_nonce:=control.resolve_provider_staging_nonce(p_request,p_org,p_actor_issuer,p_actor_subject,p_actor_sid);
 IF v_nonce IS NULL THEN RETURN NULL; END IF;
 SELECT * INTO v_r FROM control.provider_enrollment_reservations WHERE request_id=p_request;
 IF v_r.staged_at IS NULL THEN RETURN NULL; END IF;
 SELECT * INTO v_a FROM control.approved_enrollments WHERE request_id=p_request;
 PERFORM 1 FROM control.identity_accounts a JOIN control.organization_memberships m
 ON m.account_id=a.id AND m.organization_id=a.organization_id
 JOIN control.external_identities e ON e.account_id=a.id
 WHERE a.id=v_a.account_id AND a.organization_id=p_org AND NOT a.is_active AND NOT m.is_active AND NOT e.is_active
 AND e.issuer=v_r.issuer AND e.subject=v_r.provider_subject::text FOR SHARE OF a,m,e;
 IF NOT FOUND OR v_a.issuer IS DISTINCT FROM v_r.issuer OR v_a.subject IS DISTINCT FROM v_r.provider_subject::text
 OR EXISTS(SELECT 1 FROM control.external_identities WHERE account_id=v_a.account_id
 AND (issuer<>v_r.issuer OR subject<>v_r.provider_subject::text))
 OR EXISTS(SELECT 1 FROM control.customer_sessions WHERE account_id=v_a.account_id)
 OR EXISTS(SELECT 1 FROM control.account_state_audit WHERE account_id=v_a.account_id)
 THEN RETURN NULL; END IF;
 RETURN v_nonce;
END
$fn$;

-- Digest of a random 256-bit capability generated only by the trusted server.
-- Issuance is one-shot. No plaintext token or reset/reissue on retry.
CREATE FUNCTION control.issue_credential_setup_authorization(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text,p_nonce uuid,p_provider_subject uuid,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_r control.provider_enrollment_reservations%ROWTYPE;
 v_actor uuid; v_session uuid; v_now timestamptz; v_expiry timestamptz;
BEGIN
 IF p_nonce IS NULL OR p_provider_subject IS NULL OR p_digest IS NULL OR octet_length(p_digest)<>32 THEN RETURN false; END IF;
 v_nonce:=control.resolve_credential_setup_nonce(p_request,p_org,p_actor_issuer,p_actor_subject,p_actor_sid);
 IF v_nonce IS NULL OR v_nonce<>p_nonce THEN RETURN false; END IF;
 SELECT * INTO v_r FROM control.provider_enrollment_reservations WHERE request_id=p_request;
 IF v_r.provider_subject IS DISTINCT FROM p_provider_subject THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 v_now:=clock_timestamp(); v_expiry:=least(v_r.expires_at,v_now+interval '15 minutes');
 IF v_expiry<=v_now THEN RETURN false; END IF;
 INSERT INTO control.credential_setup_authorizations(request_id,token_digest,issued_at,expires_at,issued_session_id)
 VALUES(p_request,p_digest,v_now,v_expiry,v_session) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END
$fn$;

-- Internal actor-gated claim, not an end-user invitation redemption endpoint.
-- Same request lock, exact digest and current actor. No replay or reissue.
CREATE FUNCTION control.claim_credential_setup_authorization(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text,p_nonce uuid,p_provider_subject uuid,p_digest bytea)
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
 IF v_r.expires_at<=v_now THEN RETURN false; END IF;
 UPDATE control.credential_setup_authorizations SET claimed_at=v_now,claimed_session_id=v_session
 WHERE request_id=p_request AND token_digest=p_digest AND claimed_at IS NULL AND expires_at>v_now;
 RETURN FOUND;
END
$fn$;
REVOKE ALL ON FUNCTION control.resolve_credential_setup_nonce(uuid,uuid,text,text,text),
 control.issue_credential_setup_authorization(uuid,uuid,text,text,text,uuid,uuid,bytea),
 control.claim_credential_setup_authorization(uuid,uuid,text,text,text,uuid,uuid,bytea)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (17,'credential_setup_authorization');
\endif
COMMIT;
