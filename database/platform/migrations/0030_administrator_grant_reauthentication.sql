-- Revoking and restoring a local administrator grant must never resurrect
-- an already-authenticated provider session, including previously unseen sid.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=30 AND name='administrator_grant_reauthentication') AS already_applied \gset
\if :already_applied
\echo 'Migration 0030 already applied.'
\else
ALTER TABLE control.platform_administrator_grants ADD COLUMN reauthenticate_after timestamptz;
-- Existing grants predate this evidence. Fail closed without inventing auth_time.
UPDATE control.platform_administrator_grants SET reauthenticate_after=clock_timestamp();
WITH denied AS (
 UPDATE control.platform_administrator_sessions SET revoked_at=greatest(clock_timestamp(),issued_at)
 WHERE revoked_at IS NULL RETURNING id,revoked_at
)
INSERT INTO control.platform_administrator_session_audit(session_id,event_type,occurred_at)
 SELECT id,'revoked',revoked_at FROM denied;

CREATE FUNCTION control.enforce_administrator_grant_reauthentication() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
BEGIN
 IF TG_OP='INSERT' THEN
  -- New grants have no prior local revocation; provision only by trusted maintenance.
  IF NEW.reauthenticate_after IS NOT NULL THEN
   RAISE EXCEPTION 'Administrative grant barrier is server owned' USING ERRCODE='23514';
  END IF;
 ELSE
  IF NEW.reauthenticate_after IS DISTINCT FROM OLD.reauthenticate_after THEN
   RAISE EXCEPTION 'Administrative grant barrier is server owned' USING ERRCODE='23514';
  END IF;
  IF NOT OLD.is_active AND NEW.is_active THEN
   NEW.reauthenticate_after:=greatest(OLD.reauthenticate_after,clock_timestamp());
  END IF;
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER administrator_grant_reauthentication BEFORE INSERT OR UPDATE ON control.platform_administrator_grants
 FOR EACH ROW EXECUTE FUNCTION control.enforce_administrator_grant_reauthentication();
REVOKE ALL ON FUNCTION control.enforce_administrator_grant_reauthentication()
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE OR REPLACE FUNCTION control.issue_platform_administrator_session(p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_grant uuid; v_barrier timestamptz; v_row control.platform_administrator_sessions%ROWTYPE; v_now timestamptz; v_id uuid;
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_auth IS NULL
 OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)='' THEN RETURN NULL; END IF;
 -- One grant lock serializes issue, disable and self-revocation.
 SELECT id, reauthenticate_after INTO v_grant,v_barrier FROM control.platform_administrator_grants
 WHERE issuer=p_issuer AND subject=p_subject AND is_active FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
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
 AND (g.reauthenticate_after IS NULL OR p_auth>g.reauthenticate_after)
 AND s.authenticated_at=p_auth AND s.issued_at<=clock_timestamp()
 AND p_auth<=clock_timestamp() AND p_auth>clock_timestamp()-interval '12 hours'
 AND s.expires_at>clock_timestamp() AND s.revoked_at IS NULL
$fn$;

-- Preserve existing function ACLs across replacement and explicitly deny ordinary callers.
REVOKE ALL ON FUNCTION control.issue_platform_administrator_session(text,text,text,timestamptz),
 control.resolve_platform_administrator_session(text,text,text,timestamptz)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(30,'administrator_grant_reauthentication');
\endif
COMMIT;
