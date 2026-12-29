-- Initial contact proof only: a trusted, independently approved destination,
-- an existing current local session and actual mailbox challenge possession.
-- No self-selected address, address replacement, reset or account linking.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=43 AND name='initial_security_contact_proof') AS already_applied \gset
\if :already_applied
\echo 'Migration 0043 already applied.'
\else
CREATE TABLE control.initial_security_contact_candidates (
 id uuid PRIMARY KEY CHECK(id<>'00000000-0000-0000-0000-000000000000'),
 issuer text COLLATE "C" NOT NULL CHECK(char_length(issuer) BETWEEN 1 AND 512),
 subject text COLLATE "C" NOT NULL CHECK(char_length(subject) BETWEEN 1 AND 512),
 email text COLLATE "C" NOT NULL CHECK(char_length(email) BETWEEN 3 AND 254 AND email !~ '[[:cntrl:][:space:]]' AND position('@' in email)>1),
 approval_evidence uuid NOT NULL UNIQUE CHECK(approval_evidence<>'00000000-0000-0000-0000-000000000000'),
 approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(issuer,subject)
);
CREATE TABLE control.initial_security_contact_challenges (
 candidate_id uuid PRIMARY KEY REFERENCES control.initial_security_contact_candidates(id) ON DELETE RESTRICT,
 session_id uuid NOT NULL,
 digest bytea NOT NULL CHECK(octet_length(digest)=32),
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at=issued_at+interval '5 minutes'),
 delivered_at timestamptz,
 confirmed_at timestamptz,
 CHECK(delivered_at IS NULL OR (delivered_at>=issued_at AND delivered_at<expires_at)),
 CHECK(confirmed_at IS NULL OR (delivered_at IS NOT NULL AND confirmed_at>=delivered_at AND confirmed_at<expires_at))
);
REVOKE ALL ON TABLE control.initial_security_contact_candidates,control.initial_security_contact_challenges
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- This trusted adapter-only helper uses the exact signed authentication
-- tuple. The account/grant lock serializes with recovery and designation;
-- the session lock serializes with revocation. Never issue a session here.
CREATE FUNCTION control.resolve_initial_contact_session(p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_mfa boolean)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_scope uuid; v_required boolean; v_session uuid; v_now timestamptz:=clock_timestamp();
BEGIN
 IF p_auth IS NULL OR p_mfa IS NULL OR p_auth>v_now OR p_auth<=v_now-interval '5 minutes'
 OR p_sid IS NULL OR char_length(p_sid) NOT BETWEEN 1 AND 512 THEN RETURN NULL; END IF;
 SELECT scope_id,requires_mfa INTO v_scope,v_required FROM control.lock_security_subject(p_issuer,p_subject);
 IF NOT FOUND OR (v_required AND NOT p_mfa)
 OR EXISTS(SELECT 1 FROM control.identity_recovery_cases r WHERE r.issuer=p_issuer AND r.subject=p_subject AND r.completed_at IS NULL)
 THEN RETURN NULL; END IF;
 IF p_issuer ~ '/realms/platform-admin$' THEN
  v_session:=control.resolve_platform_administrator_session(p_issuer,p_subject,p_sid,p_auth);
  PERFORM 1 FROM control.platform_administrator_sessions s WHERE s.id=v_session AND s.revoked_at IS NULL FOR SHARE;
  IF NOT FOUND THEN RETURN NULL; END IF;
 ELSIF p_issuer ~ '/realms/business$' THEN
  SELECT s.id INTO v_session FROM control.customer_session_bindings b
  JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=b.account_id
  JOIN control.identity_accounts a ON a.id=s.account_id
  WHERE b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid
  AND s.organization_id=v_scope AND s.authenticated_at=p_auth AND s.revoked_at IS NULL
  AND s.issued_at<=v_now AND s.expires_at>v_now
  AND (a.credential_reauthenticate_after IS NULL OR p_auth>a.credential_reauthenticate_after)
  AND (NOT v_required OR (s.owner_mfa_verified AND p_auth>a.owner_mfa_required_since))
  AND NOT EXISTS(SELECT 1 FROM control.provider_session_logout_barriers l
   WHERE l.issuer=p_issuer AND l.subject=p_subject AND l.provider_session_id=p_sid)
  FOR SHARE OF s;
  IF NOT FOUND THEN RETURN NULL; END IF;
 ELSE RETURN NULL; END IF;
 RETURN v_session;
END
$fn$;

-- Commit a one-shot intent before SMTP. No digest or destination is returned
-- to an untrusted client. Uncertain delivery stays blocked for supervision.
CREATE FUNCTION control.issue_initial_contact_challenge(p_candidate uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_mfa boolean,p_digest bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_session uuid; v_email text; v_now timestamptz;
BEGIN
 IF p_digest IS NULL OR octet_length(p_digest)<>32 THEN RETURN NULL; END IF;
 v_session:=control.resolve_initial_contact_session(p_issuer,p_subject,p_sid,p_auth,p_mfa);
 IF v_session IS NULL THEN RETURN NULL; END IF;
 SELECT c.email INTO v_email FROM control.initial_security_contact_candidates c
 WHERE c.id=p_candidate AND c.issuer=p_issuer AND c.subject=p_subject FOR SHARE;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM control.identity_security_contacts c WHERE c.issuer=p_issuer AND c.subject=p_subject)
 THEN RETURN NULL; END IF;
 v_now:=clock_timestamp();
 INSERT INTO control.initial_security_contact_challenges(candidate_id,session_id,digest,issued_at,expires_at)
 VALUES(p_candidate,v_session,p_digest,v_now,v_now+interval '5 minutes') ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN v_email;
END
$fn$;
CREATE FUNCTION control.ack_initial_contact_delivery(p_candidate uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_mfa boolean,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_session uuid; v_now timestamptz:=clock_timestamp();
BEGIN
 v_session:=control.resolve_initial_contact_session(p_issuer,p_subject,p_sid,p_auth,p_mfa);
 IF v_session IS NULL THEN RETURN false; END IF;
 UPDATE control.initial_security_contact_challenges q SET delivered_at=v_now
 FROM control.initial_security_contact_candidates c
 WHERE q.candidate_id=p_candidate AND c.id=q.candidate_id AND c.issuer=p_issuer AND c.subject=p_subject
 AND q.session_id=v_session AND q.digest=p_digest AND q.expires_at>v_now AND q.delivered_at IS NULL;
 RETURN FOUND;
END
$fn$;
CREATE FUNCTION control.confirm_initial_contact_challenge(p_candidate uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_mfa boolean,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_session uuid; v_email text; v_now timestamptz:=clock_timestamp();
BEGIN
 v_session:=control.resolve_initial_contact_session(p_issuer,p_subject,p_sid,p_auth,p_mfa);
 IF v_session IS NULL THEN RETURN false; END IF;
 SELECT c.email INTO v_email FROM control.initial_security_contact_candidates c
 JOIN control.initial_security_contact_challenges q ON q.candidate_id=c.id
 WHERE c.id=p_candidate AND c.issuer=p_issuer AND c.subject=p_subject AND q.session_id=v_session
 AND q.digest=p_digest AND q.delivered_at IS NOT NULL AND q.confirmed_at IS NULL AND q.expires_at>v_now
 FOR UPDATE OF q;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM control.identity_security_contacts c WHERE c.issuer=p_issuer AND c.subject=p_subject)
 THEN RETURN false; END IF;
 IF NOT control.record_initial_verified_security_contact(p_issuer,p_subject,v_email,p_candidate) THEN RETURN false; END IF;
 UPDATE control.initial_security_contact_challenges SET confirmed_at=v_now WHERE candidate_id=p_candidate;
 RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION control.resolve_initial_contact_session(text,text,text,timestamptz,boolean),
 control.issue_initial_contact_challenge(uuid,text,text,text,timestamptz,boolean,bytea),
 control.ack_initial_contact_delivery(uuid,text,text,text,timestamptz,boolean,bytea),
 control.confirm_initial_contact_challenge(uuid,text,text,text,timestamptz,boolean,bytea)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(43,'initial_security_contact_proof');
\endif
COMMIT;
