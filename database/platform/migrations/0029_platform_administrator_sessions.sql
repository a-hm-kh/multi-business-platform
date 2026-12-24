-- Separate administrative identity grant and local session boundary.
-- No customer membership, provider role claim, or ordinary runtime privilege grants access.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=29 AND name='platform_administrator_sessions') AS already_applied \gset
\if :already_applied
\echo 'Migration 0029 already applied.'
\else
CREATE TABLE control.platform_administrator_grants (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 issuer text NOT NULL CHECK(char_length(issuer) BETWEEN 1 AND 512 AND issuer ~ '/realms/platform-admin$'),
 subject text NOT NULL CHECK(char_length(subject) BETWEEN 1 AND 512 AND btrim(subject)<>''),
 is_active boolean NOT NULL DEFAULT false,
 UNIQUE(issuer,subject)
);
CREATE TABLE control.platform_administrator_sessions (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 grant_id uuid NOT NULL REFERENCES control.platform_administrator_grants(id) ON DELETE RESTRICT,
 provider_session_id text NOT NULL CHECK(char_length(provider_session_id) BETWEEN 1 AND 512 AND btrim(provider_session_id)<>''),
 authenticated_at timestamptz NOT NULL,
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 revoked_at timestamptz,
 UNIQUE(grant_id,provider_session_id),
 CHECK(authenticated_at<=issued_at AND issued_at<expires_at AND expires_at=authenticated_at+interval '12 hours'),
 CHECK(revoked_at IS NULL OR revoked_at>=issued_at)
);
CREATE TABLE control.platform_administrator_session_audit (
 session_id uuid NOT NULL REFERENCES control.platform_administrator_sessions(id) ON DELETE RESTRICT,
 event_type text NOT NULL CHECK(event_type IN ('issued','revoked')),
 occurred_at timestamptz NOT NULL,
 PRIMARY KEY(session_id,event_type)
);
REVOKE ALL ON TABLE control.platform_administrator_grants,control.platform_administrator_sessions,
 control.platform_administrator_session_audit FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.prevent_administrator_grant_identity_change() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.issuer IS DISTINCT FROM OLD.issuer OR NEW.subject IS DISTINCT FROM OLD.subject
 THEN RAISE EXCEPTION 'Administrative grant identity is immutable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER administrator_grant_identity_immutable BEFORE UPDATE ON control.platform_administrator_grants
 FOR EACH ROW EXECUTE FUNCTION control.prevent_administrator_grant_identity_change();

CREATE FUNCTION control.prevent_administrator_session_change() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
BEGIN
 IF NEW.id IS DISTINCT FROM OLD.id OR NEW.grant_id IS DISTINCT FROM OLD.grant_id
 OR NEW.provider_session_id IS DISTINCT FROM OLD.provider_session_id
 OR NEW.authenticated_at IS DISTINCT FROM OLD.authenticated_at OR NEW.issued_at IS DISTINCT FROM OLD.issued_at
 OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
 OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
 THEN RAISE EXCEPTION 'Administrative session is immutable' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER administrator_session_immutable BEFORE UPDATE ON control.platform_administrator_sessions
 FOR EACH ROW EXECUTE FUNCTION control.prevent_administrator_session_change();

CREATE FUNCTION control.revoke_sessions_on_administrator_disable() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF OLD.is_active AND NOT NEW.is_active THEN
  WITH denied AS (
   UPDATE control.platform_administrator_sessions SET revoked_at=greatest(clock_timestamp(),issued_at)
   WHERE grant_id=NEW.id AND revoked_at IS NULL RETURNING id,revoked_at
  )
  INSERT INTO control.platform_administrator_session_audit(session_id,event_type,occurred_at)
   SELECT id,'revoked',revoked_at FROM denied;
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER administrator_disable_revokes_sessions AFTER UPDATE OF is_active ON control.platform_administrator_grants
 FOR EACH ROW EXECUTE FUNCTION control.revoke_sessions_on_administrator_disable();

-- The dedicated server capability calls these only with a signature-verified,
-- MFA-normalized administrator identity. SQL is an independent local gate.
CREATE FUNCTION control.issue_platform_administrator_session(p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_grant uuid; v_row control.platform_administrator_sessions%ROWTYPE; v_now timestamptz; v_id uuid;
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_auth IS NULL
 OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)='' THEN RETURN NULL; END IF;
 -- One grant lock serializes issue, disable and self-revocation.
 SELECT id INTO v_grant FROM control.platform_administrator_grants
 WHERE issuer=p_issuer AND subject=p_subject AND is_active FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT * INTO v_row FROM control.platform_administrator_sessions
 WHERE grant_id=v_grant AND provider_session_id=p_sid FOR UPDATE;
 v_now:=clock_timestamp();
 IF p_auth<=timestamptz '1970-01-01 00:00:00+00' OR p_auth>v_now OR p_auth<=v_now-interval '12 hours' THEN RETURN NULL; END IF;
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

CREATE FUNCTION control.resolve_platform_administrator_session(p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT s.id FROM control.platform_administrator_sessions s
 JOIN control.platform_administrator_grants g ON g.id=s.grant_id
 WHERE g.issuer=p_issuer AND g.subject=p_subject AND g.is_active AND s.provider_session_id=p_sid
 AND s.authenticated_at=p_auth AND s.issued_at<=clock_timestamp()
 AND p_auth<=clock_timestamp() AND p_auth>clock_timestamp()-interval '12 hours'
 AND s.expires_at>clock_timestamp() AND s.revoked_at IS NULL
$fn$;

CREATE FUNCTION control.revoke_platform_administrator_session(p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_grant uuid; v_id uuid; v_now timestamptz;
BEGIN
 SELECT id INTO v_grant FROM control.platform_administrator_grants
 WHERE issuer=p_issuer AND subject=p_subject AND is_active FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 v_id:=control.resolve_platform_administrator_session(p_issuer,p_subject,p_sid,p_auth);
 IF v_id IS NULL THEN RETURN NULL; END IF;
 v_now:=clock_timestamp();
 UPDATE control.platform_administrator_sessions SET revoked_at=v_now WHERE id=v_id AND revoked_at IS NULL;
 IF NOT FOUND THEN RETURN NULL; END IF;
 INSERT INTO control.platform_administrator_session_audit(session_id,event_type,occurred_at) VALUES(v_id,'revoked',v_now);
 RETURN v_id;
END
$fn$;
REVOKE ALL ON FUNCTION control.prevent_administrator_grant_identity_change(),control.prevent_administrator_session_change(),
 control.revoke_sessions_on_administrator_disable(),control.issue_platform_administrator_session(text,text,text,timestamptz),
 control.resolve_platform_administrator_session(text,text,text,timestamptz),control.revoke_platform_administrator_session(text,text,text,timestamptz)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(29,'platform_administrator_sessions');
\endif
COMMIT;
