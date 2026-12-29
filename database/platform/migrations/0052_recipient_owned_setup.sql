-- Second, recipient-only mailbox challenge after independent attestation.
-- The server never returns the challenge or recipient password to the verifier.
-- One durable claim; an uncertain dispatch or process restart never reissues.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=52 AND name='recipient_owned_setup') AS already_applied \gset
\if :already_applied
\echo 'Migration 0052 already applied.'
\else
CREATE TABLE control.recipient_owned_setup_challenges (
 request_id uuid PRIMARY KEY REFERENCES control.independent_handoff_attestations(request_id) ON DELETE RESTRICT,
 verifier_session_id uuid NOT NULL REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 verifier_auth timestamptz NOT NULL,
 challenge_digest bytea NOT NULL UNIQUE CHECK(octet_length(challenge_digest)=32),
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>issued_at),
 delivered_at timestamptz,
 claimed_at timestamptz,
 CHECK(delivered_at IS NULL OR (delivered_at>=issued_at AND delivered_at<expires_at)),
 CHECK(claimed_at IS NULL OR (delivered_at IS NOT NULL AND claimed_at>=delivered_at AND claimed_at<expires_at))
);
REVOKE ALL ON TABLE control.recipient_owned_setup_challenges FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.resolve_recipient_owned_setup_verifier(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_session uuid; v_now timestamptz:=clock_timestamp();
BEGIN
 IF p_auth IS NULL OR p_auth>v_now OR p_auth<=v_now-interval '5 minutes' THEN RETURN NULL; END IF;
 IF control.resolve_recipient_password_nonce(p_request,p_org,p_issuer,p_subject,p_sid) IS NULL THEN RETURN NULL; END IF;
 SELECT session_id INTO v_session FROM control.resolve_enrollment_approver(p_issuer,p_subject,p_sid,p_org);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=v_session AND authenticated_at=p_auth)
 THEN RETURN NULL; END IF;
 RETURN v_session;
END
$fn$;

CREATE FUNCTION control.issue_recipient_owned_setup(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_digest bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_session uuid; v_email text; v_expiry timestamptz; v_now timestamptz;
BEGIN
 IF p_digest IS NULL OR octet_length(p_digest)<>32 THEN RETURN NULL; END IF;
 v_session:=control.resolve_recipient_owned_setup_verifier(p_request,p_org,p_issuer,p_subject,p_sid,p_auth);
 IF v_session IS NULL THEN RETURN NULL; END IF;
 SELECT c.email,least(h.expires_at,r.expires_at,p_auth+interval '5 minutes')
 INTO v_email,v_expiry
 FROM control.enrollment_recipient_channels c
 JOIN control.provider_enrollment_reservations r ON r.request_id=c.request_id
 JOIN control.recipient_handoff_challenges h ON h.request_id=c.request_id
 JOIN control.independent_handoff_attestations a ON a.request_id=c.request_id
 WHERE c.request_id=p_request AND c.organization_id=p_org AND c.issuer=p_issuer
 AND c.provider_subject=r.provider_subject AND c.approved_session_id=v_session
 AND a.verifier_session_id=v_session AND c.delivered_at IS NOT NULL AND h.confirmed_at>=c.delivered_at
 FOR SHARE OF c,r,h,a;
 IF NOT FOUND THEN RETURN NULL; END IF;
 v_now:=clock_timestamp();
 v_expiry:=least(v_expiry,v_now+interval '2 minutes');
 IF v_expiry<=v_now OR EXISTS(SELECT 1 FROM control.recipient_password_setups WHERE request_id=p_request)
 THEN RETURN NULL; END IF;
 INSERT INTO control.recipient_owned_setup_challenges(request_id,verifier_session_id,verifier_auth,challenge_digest,issued_at,expires_at)
 VALUES(p_request,v_session,p_auth,p_digest,v_now,v_expiry) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN v_email;
END
$fn$;

CREATE FUNCTION control.ack_recipient_owned_setup(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_session uuid; v_now timestamptz;
BEGIN
 v_session:=control.resolve_recipient_owned_setup_verifier(p_request,p_org,p_issuer,p_subject,p_sid,p_auth);
 IF v_session IS NULL THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 UPDATE control.recipient_owned_setup_challenges SET delivered_at=v_now
 WHERE request_id=p_request AND verifier_session_id=v_session AND verifier_auth=p_auth
 AND challenge_digest=p_digest AND delivered_at IS NULL AND claimed_at IS NULL AND expires_at>v_now;
 RETURN FOUND;
END
$fn$;

CREATE FUNCTION control.claim_recipient_owned_setup(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_session uuid; v_now timestamptz;
BEGIN
 v_session:=control.resolve_recipient_owned_setup_verifier(p_request,p_org,p_issuer,p_subject,p_sid,p_auth);
 IF v_session IS NULL THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 UPDATE control.recipient_owned_setup_challenges SET claimed_at=v_now
 WHERE request_id=p_request AND verifier_session_id=v_session AND verifier_auth=p_auth
 AND challenge_digest=p_digest AND delivered_at IS NOT NULL AND claimed_at IS NULL AND expires_at>v_now;
 RETURN FOUND;
END
$fn$;

-- Independently enforce a consumed mailbox challenge even if an old trusted
-- credential writer is invoked directly. No historical fixture bypass.
CREATE FUNCTION control.require_recipient_owned_setup_claim() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM control.recipient_owned_setup_challenges c
 WHERE c.request_id=NEW.request_id AND c.verifier_session_id=NEW.started_session_id
 AND c.claimed_at IS NOT NULL AND c.expires_at>clock_timestamp()) THEN
  RAISE EXCEPTION 'Recipient-owned credential setup claim required' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER recipient_password_requires_owned_claim BEFORE INSERT ON control.recipient_password_setups
 FOR EACH ROW EXECUTE FUNCTION control.require_recipient_owned_setup_claim();
REVOKE ALL ON FUNCTION control.resolve_recipient_owned_setup_verifier(uuid,uuid,text,text,text,timestamptz),
 control.issue_recipient_owned_setup(uuid,uuid,text,text,text,timestamptz,bytea),
 control.ack_recipient_owned_setup(uuid,uuid,text,text,text,timestamptz,bytea),
 control.claim_recipient_owned_setup(uuid,uuid,text,text,text,timestamptz,bytea),
 control.require_recipient_owned_setup_claim() FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(52,'recipient_owned_setup');
\endif
COMMIT;
