-- Recovery is a dedicated administrative process, never an MFA bypass.
-- All caller evidence must be verified by a trusted server adapter; no public
-- route or operational runtime grant is introduced by this migration.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=35 AND name='identity_recovery_and_notifications') AS already_applied \gset
\if :already_applied
\echo 'Migration 0035 already applied.'
\else
ALTER TABLE control.identity_accounts ADD COLUMN credential_reauthenticate_after timestamptz;
ALTER TABLE control.platform_administrator_grants ADD COLUMN credential_reauthenticate_after timestamptz;

CREATE TABLE control.identity_security_contacts (
 issuer text COLLATE "C" NOT NULL CHECK(char_length(issuer) BETWEEN 1 AND 512),
 subject text COLLATE "C" NOT NULL CHECK(char_length(subject) BETWEEN 1 AND 512),
 email text COLLATE "C" NOT NULL CHECK(char_length(email) BETWEEN 3 AND 254 AND email !~ '[[:cntrl:][:space:]]' AND position('@' in email)>1),
 verification_evidence uuid NOT NULL UNIQUE,
 verified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(issuer,subject)
);
-- A grant is deliberately distinct from ordinary management and enrollment.
-- The zero scope is reserved for the separate platform-admin realm.
CREATE TABLE control.platform_recovery_operator_grants (
 grant_id uuid NOT NULL REFERENCES control.platform_administrator_grants(id) ON DELETE RESTRICT,
 scope_id uuid NOT NULL,
 PRIMARY KEY(grant_id,scope_id)
);
CREATE TABLE control.identity_recovery_cases (
 id uuid PRIMARY KEY,
 issuer text COLLATE "C" NOT NULL,
 subject text COLLATE "C" NOT NULL,
 scope_id uuid NOT NULL,
 actor_session_id uuid NOT NULL REFERENCES control.platform_administrator_sessions(id) ON DELETE RESTRICT,
 email text COLLATE "C" NOT NULL,
 baseline_credential uuid NOT NULL,
 begun_at timestamptz NOT NULL,
 dispatch_started_at timestamptz,
 dispatch_observed_at timestamptz,
 completed_at timestamptz,
 replacement_credential uuid,
 completion_auth timestamptz,
 FOREIGN KEY(issuer,subject) REFERENCES control.identity_security_contacts(issuer,subject) ON DELETE RESTRICT,
 CHECK(dispatch_started_at IS NULL OR dispatch_started_at>=begun_at),
 CHECK(dispatch_observed_at IS NULL OR (dispatch_started_at IS NOT NULL AND dispatch_observed_at>=dispatch_started_at)),
 CHECK((completed_at IS NULL AND replacement_credential IS NULL AND completion_auth IS NULL)
 OR (completed_at IS NOT NULL AND replacement_credential IS NOT NULL AND replacement_credential<>baseline_credential
 AND completion_auth IS NOT NULL AND dispatch_started_at IS NOT NULL AND completion_auth>begun_at AND completed_at>=completion_auth))
);
CREATE UNIQUE INDEX one_open_identity_recovery ON control.identity_recovery_cases(issuer,subject) WHERE completed_at IS NULL;
CREATE TABLE control.identity_security_audit (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 issuer text COLLATE "C" NOT NULL,
 subject text COLLATE "C" NOT NULL,
 source_id text COLLATE "C" NOT NULL,
 kind text NOT NULL CHECK(kind IN ('recovery_started','recovery_completed','password_changed','recovery_contact_changed')),
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(issuer,source_id,kind)
);
CREATE TABLE control.identity_security_notifications (
 audit_id uuid PRIMARY KEY REFERENCES control.identity_security_audit(id) ON DELETE RESTRICT,
 email text COLLATE "C",
 queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0),
 lease_id uuid,
 lease_until timestamptz,
 delivered_at timestamptz,
 CHECK((lease_id IS NULL)=(lease_until IS NULL)),
 CHECK(delivered_at IS NULL OR (email IS NOT NULL AND delivered_at>=queued_at AND lease_id IS NULL))
);
REVOKE ALL ON TABLE control.identity_security_contacts,control.platform_recovery_operator_grants,
 control.identity_recovery_cases,control.identity_security_audit,control.identity_security_notifications
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.security_cutoff_monotonic() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
BEGIN
 IF OLD.credential_reauthenticate_after IS NOT NULL
 AND (NEW.credential_reauthenticate_after IS NULL OR NEW.credential_reauthenticate_after<OLD.credential_reauthenticate_after)
 THEN RAISE EXCEPTION 'Credential security cutoff cannot decrease' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER customer_credential_cutoff_monotonic BEFORE UPDATE OF credential_reauthenticate_after
 ON control.identity_accounts FOR EACH ROW EXECUTE FUNCTION control.security_cutoff_monotonic();
CREATE TRIGGER administrator_credential_cutoff_monotonic BEFORE UPDATE OF credential_reauthenticate_after
 ON control.platform_administrator_grants FOR EACH ROW EXECUTE FUNCTION control.security_cutoff_monotonic();

-- This internal lookup never identifies a person by email. The exact already
-- linked subject is authoritative; separate accounts may share contact email.
CREATE FUNCTION control.lock_security_subject(p_issuer text,p_subject text)
RETURNS TABLE(scope_id uuid,requires_mfa boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL THEN RETURN; END IF;
 IF p_issuer ~ '/realms/business$' THEN
  RETURN QUERY SELECT a.organization_id,a.owner_mfa_required_since IS NOT NULL
  FROM control.external_identities e JOIN control.identity_accounts a ON a.id=e.account_id
  JOIN control.organization_memberships m ON m.account_id=a.id AND m.organization_id=a.organization_id
  JOIN control.organizations o ON o.id=a.organization_id
  WHERE e.issuer=p_issuer AND e.subject=p_subject AND e.is_active AND a.is_active AND m.is_active AND o.status='active'
  FOR UPDATE OF a FOR SHARE OF e,m,o;
 ELSIF p_issuer ~ '/realms/platform-admin$' THEN
  RETURN QUERY SELECT '00000000-0000-0000-0000-000000000000'::uuid,true
  FROM control.platform_administrator_grants g WHERE g.issuer=p_issuer AND g.subject=p_subject AND g.is_active FOR UPDATE OF g;
 END IF;
END
$fn$;

-- First verified contact only. An existing contact cannot be replaced by
-- enrollment, an asserted email claim or a recovery request.
CREATE FUNCTION control.record_initial_verified_security_contact(p_issuer text,p_subject text,p_email text,p_evidence uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_evidence IS NULL OR p_evidence='00000000-0000-0000-0000-000000000000'
 OR p_email IS NULL OR char_length(p_email) NOT BETWEEN 3 AND 254 OR p_email ~ '[[:cntrl:][:space:]]' OR position('@' in p_email)<=1
 THEN RETURN false; END IF;
 PERFORM 1 FROM control.lock_security_subject(p_issuer,p_subject);
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO control.identity_security_contacts(issuer,subject,email,verification_evidence)
 VALUES(p_issuer,p_subject,p_email,p_evidence) ON CONFLICT DO NOTHING;
 RETURN EXISTS(SELECT 1 FROM control.identity_security_contacts WHERE issuer=p_issuer AND subject=p_subject AND email=p_email AND verification_evidence=p_evidence);
END
$fn$;

-- Caller already holds the authoritative account/grant lock. Revocation and
-- cutoff commit with the audit; never change account active status.
CREATE FUNCTION control.invalidate_security_subject(p_issuer text,p_subject text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_id uuid; v_now timestamptz:=clock_timestamp();
BEGIN
 IF p_issuer ~ '/realms/business$' THEN
  SELECT account_id INTO v_id FROM control.external_identities WHERE issuer=p_issuer AND subject=p_subject;
  UPDATE control.identity_accounts SET credential_reauthenticate_after=greatest(credential_reauthenticate_after,v_now) WHERE id=v_id;
  WITH denied AS (
   UPDATE control.customer_sessions SET revoked_at=greatest(v_now,issued_at) WHERE account_id=v_id AND revoked_at IS NULL RETURNING id,revoked_at
  ) INSERT INTO control.session_lifecycle_audit(session_id,event_type,occurred_at)
    SELECT id,'revoked',revoked_at FROM denied ON CONFLICT(session_id,event_type) DO NOTHING;
 ELSIF p_issuer ~ '/realms/platform-admin$' THEN
  SELECT id INTO v_id FROM control.platform_administrator_grants WHERE issuer=p_issuer AND subject=p_subject;
  UPDATE control.platform_administrator_grants SET credential_reauthenticate_after=greatest(credential_reauthenticate_after,v_now) WHERE id=v_id;
  WITH denied AS (
   UPDATE control.platform_administrator_sessions SET revoked_at=greatest(v_now,issued_at) WHERE grant_id=v_id AND revoked_at IS NULL RETURNING id,revoked_at
  ) INSERT INTO control.platform_administrator_session_audit(session_id,event_type,occurred_at)
    SELECT id,'revoked',revoked_at FROM denied ON CONFLICT(session_id,event_type) DO NOTHING;
 END IF;
END
$fn$;

CREATE FUNCTION control.append_security_notice(p_issuer text,p_subject text,p_source text,p_kind text,p_email text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_id uuid; v_subject text;
BEGIN
 INSERT INTO control.identity_security_audit(issuer,subject,source_id,kind)
 VALUES(p_issuer,p_subject,p_source,p_kind) ON CONFLICT DO NOTHING RETURNING id INTO v_id;
 IF NOT FOUND THEN
  SELECT subject INTO v_subject FROM control.identity_security_audit WHERE issuer=p_issuer AND source_id=p_source AND kind=p_kind;
  RETURN FOUND AND v_subject=p_subject COLLATE "C";
 END IF;
 INSERT INTO control.identity_security_notifications(audit_id,email) VALUES(v_id,p_email);
 RETURN true;
END
$fn$;

-- Only an explicitly scoped central administrator with a current exact local
-- MFA session can start a documented administrative recovery. The server
-- also verifies the actor's current provider state before invoking this.
CREATE FUNCTION control.begin_identity_recovery(p_id uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text,p_actor_auth timestamptz,
 p_issuer text,p_subject text,p_baseline uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_grant uuid; v_scope uuid; v_email text; v_row control.identity_recovery_cases%ROWTYPE;
BEGIN
 IF p_id IS NULL OR p_id='00000000-0000-0000-0000-000000000000' OR p_baseline IS NULL
 OR p_baseline='00000000-0000-0000-0000-000000000000' OR p_actor_issuer=p_issuer AND p_actor_subject=p_subject
 OR p_actor_auth IS NULL OR p_actor_auth<=clock_timestamp()-interval '5 minutes'
 THEN RETURN false; END IF;
 v_actor:=control.resolve_platform_administrator_session(p_actor_issuer,p_actor_subject,p_actor_sid,p_actor_auth);
 IF v_actor IS NULL THEN RETURN false; END IF;
 SELECT s.grant_id INTO v_grant FROM control.platform_administrator_sessions s
 JOIN control.platform_administrator_grants g ON g.id=s.grant_id WHERE s.id=v_actor AND g.is_active AND s.revoked_at IS NULL FOR SHARE OF s,g;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT scope_id INTO v_scope FROM control.lock_security_subject(p_issuer,p_subject);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM control.platform_recovery_operator_grants WHERE grant_id=v_grant AND scope_id=v_scope)
 OR control.resolve_platform_administrator_session(p_actor_issuer,p_actor_subject,p_actor_sid,p_actor_auth) IS DISTINCT FROM v_actor THEN RETURN false; END IF;
 SELECT email INTO v_email FROM control.identity_security_contacts WHERE issuer=p_issuer AND subject=p_subject FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO v_row FROM control.identity_recovery_cases WHERE id=p_id;
 IF FOUND THEN RETURN v_row.issuer=p_issuer AND v_row.subject=p_subject AND v_row.scope_id=v_scope
 AND v_row.actor_session_id=v_actor AND v_row.baseline_credential=p_baseline AND v_row.completed_at IS NULL; END IF;
 INSERT INTO control.identity_recovery_cases(id,issuer,subject,scope_id,actor_session_id,email,baseline_credential,begun_at)
 VALUES(p_id,p_issuer,p_subject,v_scope,v_actor,v_email,p_baseline,clock_timestamp()) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM control.invalidate_security_subject(p_issuer,p_subject);
 PERFORM control.append_security_notice(p_issuer,p_subject,p_id::text,'recovery_started',v_email);
 RETURN true;
END
$fn$;

-- Worker capability: claim exactly once before sending a provider-owned
-- password-update action link. An uncertain dispatch stays pending, no
-- automatic resend or activation. Passwords and reset links are never stored.
CREATE FUNCTION control.claim_identity_recovery_dispatch(p_id uuid)
RETURNS TABLE(issuer text,subject text,email text,baseline_credential uuid)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 UPDATE control.identity_recovery_cases r SET dispatch_started_at=clock_timestamp()
 WHERE r.id=p_id AND r.dispatch_started_at IS NULL AND r.completed_at IS NULL
 RETURNING r.issuer,r.subject,r.email,r.baseline_credential
$fn$;
CREATE FUNCTION control.observe_identity_recovery_dispatch(p_id uuid,p_issuer text,p_subject text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 UPDATE control.identity_recovery_cases SET dispatch_observed_at=clock_timestamp()
 WHERE id=p_id AND issuer=p_issuer AND subject=p_subject AND dispatch_started_at IS NOT NULL
 AND dispatch_observed_at IS NULL AND completed_at IS NULL;
 RETURN FOUND;
END
$fn$;

-- Completion is trusted provider readback + fresh signature-verified target
-- authentication. Owners and central administrators must retain MFA. The
-- server must check live provider state; it cannot pass a request-body flag.
-- A further fresh sign-in is required after completion; no session is issued here.
CREATE FUNCTION control.complete_identity_recovery(p_id uuid,p_issuer text,p_subject text,p_auth timestamptz,p_mfa boolean,
 p_email text,p_new_credential uuid,p_credential_created timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_scope uuid; v_requires_mfa boolean; v_row control.identity_recovery_cases%ROWTYPE; v_now timestamptz;
BEGIN
 IF p_new_credential IS NULL OR p_new_credential='00000000-0000-0000-0000-000000000000'
 OR p_auth IS NULL OR p_credential_created IS NULL OR p_email IS NULL THEN RETURN false; END IF;
 SELECT scope_id,requires_mfa INTO v_scope,v_requires_mfa FROM control.lock_security_subject(p_issuer,p_subject);
 IF NOT FOUND OR (v_requires_mfa AND p_mfa IS DISTINCT FROM true) THEN RETURN false; END IF;
 SELECT * INTO v_row FROM control.identity_recovery_cases WHERE id=p_id AND issuer=p_issuer AND subject=p_subject AND scope_id=v_scope FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 IF v_row.completed_at IS NOT NULL THEN RETURN v_row.replacement_credential=p_new_credential AND v_row.completion_auth=p_auth AND v_row.email=p_email; END IF;
 v_now:=clock_timestamp();
 IF v_row.dispatch_started_at IS NULL OR p_new_credential=v_row.baseline_credential
 OR p_email IS DISTINCT FROM v_row.email OR p_credential_created<v_row.dispatch_started_at OR p_credential_created>=p_auth
 OR p_auth>v_now OR p_auth<=v_now-interval '5 minutes' OR p_auth<=v_row.begun_at
 THEN RETURN false; END IF;
 UPDATE control.identity_recovery_cases SET completed_at=v_now,replacement_credential=p_new_credential,completion_auth=p_auth WHERE id=p_id;
 PERFORM control.invalidate_security_subject(p_issuer,p_subject);
 PERFORM control.append_security_notice(p_issuer,p_subject,p_id::text,'recovery_completed',v_row.email);
 RETURN true;
END
$fn$;

-- For independently verified provider security events outside recovery.
-- Exact replay is idempotent. Unknown/unverified destination is held (NULL),
-- never silently delivered to a caller-supplied or newly changed address.
CREATE FUNCTION control.apply_verified_identity_security_event(p_issuer text,p_subject text,p_event text,p_kind text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_old text; v_email text;
BEGIN
 IF p_event IS NULL OR char_length(p_event) NOT BETWEEN 1 AND 512 OR btrim(p_event)=''
 OR p_kind IS NULL OR p_kind NOT IN ('password_changed','recovery_contact_changed') THEN RETURN false; END IF;
 PERFORM 1 FROM control.lock_security_subject(p_issuer,p_subject);
 IF NOT FOUND THEN RETURN false; END IF;
 -- Serialize event ID across distinct subjects as well as subject changes.
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_event,p_kind)::text,52435));
 SELECT subject INTO v_old FROM control.identity_security_audit WHERE issuer=p_issuer AND source_id=p_event AND kind=p_kind;
 IF FOUND THEN RETURN v_old=p_subject COLLATE "C"; END IF;
 SELECT email INTO v_email FROM control.identity_security_contacts WHERE issuer=p_issuer AND subject=p_subject;
 PERFORM control.invalidate_security_subject(p_issuer,p_subject);
 RETURN control.append_security_notice(p_issuer,p_subject,p_event,p_kind,v_email);
END
$fn$;

-- Dedicated mail worker only: fixed message categories, immutable recipient,
-- bounded lease, at-least-once delivery. SMTP success is not proof of reading.
CREATE FUNCTION control.claim_identity_security_notification()
RETURNS TABLE(audit_id uuid,email text,kind text,lease_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 RETURN QUERY WITH picked AS (
  SELECT n.audit_id FROM control.identity_security_notifications n
  WHERE n.email IS NOT NULL AND n.delivered_at IS NULL
  AND (n.lease_until IS NULL OR n.lease_until<=clock_timestamp())
  ORDER BY n.queued_at,n.audit_id LIMIT 1 FOR UPDATE SKIP LOCKED
 ), claimed AS (
  UPDATE control.identity_security_notifications n SET lease_id=gen_random_uuid(),
   lease_until=clock_timestamp()+interval '2 minutes',attempts=n.attempts+1
  FROM picked p WHERE n.audit_id=p.audit_id RETURNING n.audit_id,n.email,n.lease_id
 ) SELECT c.audit_id,c.email,a.kind,c.lease_id FROM claimed c JOIN control.identity_security_audit a ON a.id=c.audit_id;
END
$fn$;
CREATE FUNCTION control.ack_identity_security_notification(p_id uuid,p_lease uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 UPDATE control.identity_security_notifications SET delivered_at=clock_timestamp(),lease_id=NULL,lease_until=NULL
 WHERE audit_id=p_id AND lease_id=p_lease AND delivered_at IS NULL AND lease_until>clock_timestamp();
 RETURN FOUND;
END
$fn$;

CREATE OR REPLACE FUNCTION control.issue_customer_session_with_assurance(p_issuer text,p_subject text,p_sid text,p_org uuid,p_auth timestamptz,p_owner_mfa boolean)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_owner_since timestamptz; v_security_since timestamptz; v_account uuid; v_session uuid; v_org uuid; v_row control.customer_sessions%ROWTYPE; v_now timestamptz;
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_org IS NULL OR p_auth IS NULL
 OR p_org='00000000-0000-0000-0000-000000000000'
 OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR btrim(p_issuer)=''
 OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject)=''
 OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)='' THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52401));
 IF EXISTS(SELECT 1 FROM control.provider_session_logout_barriers
 WHERE issuer=p_issuer AND subject=p_subject AND provider_session_id=p_sid) THEN RETURN NULL; END IF;
 SELECT a.id,a.owner_mfa_required_since,a.credential_reauthenticate_after INTO v_account,v_owner_since,v_security_since FROM control.external_identities e
 JOIN control.identity_accounts a ON a.id=e.account_id
 JOIN control.organization_memberships m ON m.account_id=a.id AND m.organization_id=p_org
 JOIN control.organizations o ON o.id=m.organization_id
 WHERE e.issuer=p_issuer AND e.subject=p_subject AND e.is_active AND a.is_active
 AND m.is_active AND a.organization_id=p_org AND o.status='active' FOR SHARE OF e,a,m,o;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF (v_security_since IS NOT NULL AND p_auth<=v_security_since)
 OR EXISTS(SELECT 1 FROM control.identity_recovery_cases WHERE issuer=p_issuer AND subject=p_subject AND completed_at IS NULL)
 THEN RETURN NULL; END IF;
 IF p_owner_mfa IS NULL OR p_owner_mfa IS DISTINCT FROM (v_owner_since IS NOT NULL)
 OR (v_owner_since IS NOT NULL AND p_auth<=v_owner_since) THEN RETURN NULL; END IF;
 SELECT s.* INTO v_row FROM control.customer_session_bindings b
 JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=b.account_id
 WHERE b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid FOR UPDATE OF s;
 v_now:=clock_timestamp();
 IF p_auth<=timestamptz '1970-01-01 00:00:00+00' OR p_auth>v_now OR p_auth<=v_now-interval '12 hours' THEN RETURN NULL; END IF;
 IF FOUND THEN
  IF v_row.organization_id=p_org AND v_row.account_id=v_account AND v_row.authenticated_at=p_auth
  AND v_row.owner_mfa_verified=p_owner_mfa AND v_row.revoked_at IS NULL AND v_row.issued_at<=v_now AND v_row.expires_at>v_now
  THEN RETURN v_row.id; END IF;
  RETURN NULL;
 END IF;
 v_session:=gen_random_uuid();
 INSERT INTO control.customer_sessions(id,account_id,organization_id,issued_at,expires_at,authenticated_at,owner_mfa_verified)
 VALUES(v_session,v_account,p_org,v_now,p_auth+interval '12 hours',p_auth,p_owner_mfa);
 INSERT INTO control.customer_session_bindings(issuer,subject,provider_session_id,account_id,session_id)
 VALUES(p_issuer,p_subject,p_sid,v_account,v_session);
 INSERT INTO control.session_lifecycle_audit(session_id,event_type,occurred_at) VALUES(v_session,'issued',v_now);
 RETURN v_session;
END
$fn$;
CREATE OR REPLACE FUNCTION control.issue_platform_administrator_session(p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_grant uuid; v_barrier timestamptz; v_security_since timestamptz; v_row control.platform_administrator_sessions%ROWTYPE; v_now timestamptz; v_id uuid;
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_auth IS NULL
 OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)='' THEN RETURN NULL; END IF;
 -- Serialize with signed provider logout even when no grant/session exists.
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52431));
 IF EXISTS(SELECT 1 FROM control.platform_administrator_logout_barriers
 WHERE issuer=p_issuer AND subject=p_subject AND provider_session_id=p_sid) THEN RETURN NULL; END IF;
 -- One grant lock also serializes issue, disable and self-revocation.
 SELECT id, reauthenticate_after,credential_reauthenticate_after INTO v_grant,v_barrier,v_security_since FROM control.platform_administrator_grants
 WHERE issuer=p_issuer AND subject=p_subject AND is_active FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF (v_security_since IS NOT NULL AND p_auth<=v_security_since)
 OR EXISTS(SELECT 1 FROM control.identity_recovery_cases WHERE issuer=p_issuer AND subject=p_subject AND completed_at IS NULL)
 THEN RETURN NULL; END IF;
 SELECT * INTO v_row FROM control.platform_administrator_sessions
 WHERE grant_id=v_grant AND provider_session_id=p_sid FOR UPDATE;
 v_now:=clock_timestamp();
 IF (v_barrier IS NOT NULL AND p_auth<=v_barrier) OR p_auth<=timestamptz '1970-01-01 00:00:00+00' OR p_auth>v_now OR p_auth<=v_now-interval '12 hours' THEN RETURN NULL; END IF;
 IF FOUND THEN
  IF v_row.authenticated_at=p_auth AND v_row.revoked_at IS NULL AND v_row.expires_at>v_now THEN RETURN v_row.id; END IF;
  RETURN NULL;
 END IF;
 INSERT INTO control.platform_administrator_sessions(grant_id,provider_session_id,authenticated_at,issued_at,expires_at)
 VALUES(v_grant,p_sid,p_auth,v_now,p_auth+interval '12 hours') RETURNING id INTO v_id;
 INSERT INTO control.platform_administrator_session_audit(session_id,event_type,occurred_at) VALUES(v_id,'issued',v_now);
 RETURN v_id;
END
$fn$;

CREATE OR REPLACE FUNCTION control.resolve_platform_administrator_session(p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT s.id FROM control.platform_administrator_sessions s
 JOIN control.platform_administrator_grants g ON g.id=s.grant_id
 WHERE g.issuer=p_issuer AND g.subject=p_subject AND g.is_active AND s.provider_session_id=p_sid
 AND NOT EXISTS(SELECT 1 FROM control.platform_administrator_logout_barriers b
 WHERE b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid)
 AND (g.reauthenticate_after IS NULL OR p_auth>g.reauthenticate_after)
 AND (g.credential_reauthenticate_after IS NULL OR p_auth>g.credential_reauthenticate_after)
 AND NOT EXISTS(SELECT 1 FROM control.identity_recovery_cases r WHERE r.issuer=p_issuer AND r.subject=p_subject AND r.completed_at IS NULL)
 AND s.authenticated_at=p_auth AND s.issued_at<=clock_timestamp()
 AND p_auth<=clock_timestamp() AND p_auth>clock_timestamp()-interval '12 hours'
 AND s.expires_at>clock_timestamp() AND s.revoked_at IS NULL
$fn$;

REVOKE ALL ON FUNCTION control.security_cutoff_monotonic(),control.lock_security_subject(text,text),
 control.record_initial_verified_security_contact(text,text,text,uuid),control.invalidate_security_subject(text,text),
 control.append_security_notice(text,text,text,text,text),control.begin_identity_recovery(uuid,text,text,text,timestamptz,text,text,uuid),
 control.claim_identity_recovery_dispatch(uuid),control.observe_identity_recovery_dispatch(uuid,text,text),
 control.complete_identity_recovery(uuid,text,text,timestamptz,boolean,text,uuid,timestamptz),
 control.apply_verified_identity_security_event(text,text,text,text),control.claim_identity_security_notification(),
 control.ack_identity_security_notification(uuid,uuid),control.issue_customer_session_with_assurance(text,text,text,uuid,timestamptz,boolean),
 control.issue_platform_administrator_session(text,text,text,timestamptz),control.resolve_platform_administrator_session(text,text,text,timestamptz)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(35,'identity_recovery_and_notifications');
\endif
COMMIT;
