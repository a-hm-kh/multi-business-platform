-- DEC-028: one absolute 12-hour authentication window for every account.
-- Forward migration: existing records have no verified original auth_time.
-- Never invent an authentication instant or revive an old provider session.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=26 AND name='uniform_session_deadline') AS already_applied \gset
\if :already_applied
\echo 'Migration 0026 already applied.'
\else
ALTER TABLE control.customer_sessions ADD COLUMN authenticated_at timestamptz;
WITH revoked AS (
 UPDATE control.customer_sessions SET revoked_at=greatest(clock_timestamp(),issued_at)
 WHERE revoked_at IS NULL RETURNING id,revoked_at
)
INSERT INTO control.session_lifecycle_audit(session_id,event_type,occurred_at)
 SELECT id,'revoked',revoked_at FROM revoked ON CONFLICT(session_id,event_type) DO NOTHING;
ALTER TABLE control.customer_sessions ADD CONSTRAINT ck_customer_original_authentication_deadline CHECK (
 (authenticated_at IS NULL AND revoked_at IS NOT NULL)
 OR (authenticated_at IS NOT NULL AND expires_at IS NOT NULL
 AND authenticated_at<=issued_at AND expires_at<=authenticated_at+interval '12 hours'));
CREATE FUNCTION control.prevent_session_deadline_extension() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
BEGIN
 IF NEW.authenticated_at IS DISTINCT FROM OLD.authenticated_at
 OR NEW.issued_at IS DISTINCT FROM OLD.issued_at
 OR (OLD.expires_at IS NOT NULL AND (NEW.expires_at IS NULL OR NEW.expires_at>OLD.expires_at))
 OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
 THEN RAISE EXCEPTION 'Session original authentication/deadline/revocation is immutable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER session_deadline_immutable BEFORE UPDATE OF authenticated_at,issued_at,expires_at,revoked_at
 ON control.customer_sessions FOR EACH ROW EXECUTE FUNCTION control.prevent_session_deadline_extension();

-- The previous signatures lack signed original authentication time. Leave
-- fail-closed stubs to make outdated callers fail without creating sessions.
CREATE OR REPLACE FUNCTION control.issue_customer_session(p_issuer text,p_subject text,p_sid text,p_org uuid)
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$ SELECT NULL::uuid $fn$;
CREATE OR REPLACE FUNCTION control.issue_customer_session_core(p_issuer text,p_subject text,p_sid text,p_org uuid)
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$ SELECT NULL::uuid $fn$;
REVOKE ALL ON FUNCTION control.issue_customer_session(text,text,text,uuid),
 control.issue_customer_session_core(text,text,text,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Trusted server passes original auth_time from signature-verified access
-- token, never its iat, refresh time, request input or the database issue time.
CREATE FUNCTION control.issue_customer_session(p_issuer text,p_subject text,p_sid text,p_org uuid,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_account uuid; v_session uuid; v_org uuid; v_row control.customer_sessions%ROWTYPE; v_now timestamptz;
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_org IS NULL OR p_auth IS NULL
 OR p_org='00000000-0000-0000-0000-000000000000'
 OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR btrim(p_issuer)=''
 OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject)=''
 OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)='' THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52401));
 IF EXISTS(SELECT 1 FROM control.provider_session_logout_barriers
 WHERE issuer=p_issuer AND subject=p_subject AND provider_session_id=p_sid) THEN RETURN NULL; END IF;
 SELECT a.id INTO v_account FROM control.external_identities e
 JOIN control.identity_accounts a ON a.id=e.account_id
 JOIN control.organization_memberships m ON m.account_id=a.id AND m.organization_id=p_org
 JOIN control.organizations o ON o.id=m.organization_id
 WHERE e.issuer=p_issuer AND e.subject=p_subject AND e.is_active AND a.is_active
 AND m.is_active AND a.organization_id=p_org AND o.status='active' FOR SHARE OF e,a,m,o;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT s.* INTO v_row FROM control.customer_session_bindings b
 JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=b.account_id
 WHERE b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid FOR UPDATE OF s;
 v_now:=clock_timestamp();
 IF p_auth<=timestamptz '1970-01-01 00:00:00+00' OR p_auth>v_now OR p_auth<=v_now-interval '12 hours' THEN RETURN NULL; END IF;
 IF FOUND THEN
  IF v_row.organization_id=p_org AND v_row.account_id=v_account AND v_row.authenticated_at=p_auth
  AND v_row.revoked_at IS NULL AND v_row.issued_at<=v_now AND v_row.expires_at>v_now
  THEN RETURN v_row.id; END IF;
  RETURN NULL;
 END IF;
 v_session:=gen_random_uuid();
 INSERT INTO control.customer_sessions(id,account_id,organization_id,issued_at,expires_at,authenticated_at)
 VALUES(v_session,v_account,p_org,v_now,p_auth+interval '12 hours',p_auth);
 INSERT INTO control.customer_session_bindings(issuer,subject,provider_session_id,account_id,session_id)
 VALUES(p_issuer,p_subject,p_sid,v_account,v_session);
 INSERT INTO control.session_lifecycle_audit(session_id,event_type,occurred_at) VALUES(v_session,'issued',v_now);
 RETURN v_session;
END
$fn$;
REVOKE ALL ON FUNCTION control.issue_customer_session(text,text,text,uuid,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.issue_customer_session(text,text,text,uuid,timestamptz) TO platform_session_writer;

INSERT INTO control.schema_migrations(version,name) VALUES (26,'uniform_session_deadline');
\endif
COMMIT;
