-- Separate administrative revocation receipts and durable denial markers.
-- A verified logout is a revocation signal only, never a grant or login.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=31 AND name='administrator_provider_logout') AS already_applied \gset
\if :already_applied
\echo 'Migration 0031 already applied.'
\else
CREATE TABLE control.platform_administrator_logout_receipts (
 issuer text COLLATE "C" NOT NULL CHECK(char_length(issuer) BETWEEN 1 AND 512 AND issuer ~ '/realms/platform-admin$'),
 event_id text COLLATE "C" NOT NULL CHECK(char_length(event_id) BETWEEN 1 AND 512 AND btrim(event_id)<>''),
 subject text COLLATE "C" NOT NULL CHECK(char_length(subject) BETWEEN 1 AND 512 AND btrim(subject)<>''),
 provider_session_id text COLLATE "C" NOT NULL CHECK(char_length(provider_session_id) BETWEEN 1 AND 512 AND btrim(provider_session_id)<>''),
 received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(issuer,event_id)
);
CREATE TABLE control.platform_administrator_logout_barriers (
 issuer text COLLATE "C" NOT NULL CHECK(char_length(issuer) BETWEEN 1 AND 512 AND issuer ~ '/realms/platform-admin$'),
 subject text COLLATE "C" NOT NULL CHECK(char_length(subject) BETWEEN 1 AND 512 AND btrim(subject)<>''),
 provider_session_id text COLLATE "C" NOT NULL CHECK(char_length(provider_session_id) BETWEEN 1 AND 512 AND btrim(provider_session_id)<>''),
 received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(issuer,subject,provider_session_id)
);
REVOKE ALL ON TABLE control.platform_administrator_logout_receipts,control.platform_administrator_logout_barriers
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.apply_platform_administrator_logout(p_issuer text,p_subject text,p_sid text,p_jti text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_inserted integer; v_subject text; v_sid text; v_grant uuid;
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_jti IS NULL
 OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR p_issuer !~ '/realms/platform-admin$'
 OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject)=''
 OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)=''
 OR char_length(p_jti) NOT BETWEEN 1 AND 512 OR btrim(p_jti)='' THEN RETURN false; END IF;
 INSERT INTO control.platform_administrator_logout_receipts(issuer,event_id,subject,provider_session_id)
 VALUES(p_issuer,p_jti,p_subject,p_sid) ON CONFLICT DO NOTHING;
 GET DIAGNOSTICS v_inserted=ROW_COUNT;
 IF v_inserted=0 THEN
  SELECT subject,provider_session_id INTO v_subject,v_sid FROM control.platform_administrator_logout_receipts
  WHERE issuer=p_issuer AND event_id=p_jti;
  RETURN FOUND AND v_subject COLLATE "C"=p_subject COLLATE "C" AND v_sid COLLATE "C"=p_sid COLLATE "C";
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52431));
 INSERT INTO control.platform_administrator_logout_barriers(issuer,subject,provider_session_id)
 VALUES(p_issuer,p_subject,p_sid) ON CONFLICT DO NOTHING;
 SELECT id INTO v_grant FROM control.platform_administrator_grants WHERE issuer=p_issuer AND subject=p_subject FOR UPDATE;
 IF FOUND THEN
  WITH denied AS (
   UPDATE control.platform_administrator_sessions SET revoked_at=greatest(clock_timestamp(),issued_at)
   WHERE grant_id=v_grant AND provider_session_id=p_sid AND revoked_at IS NULL RETURNING id,revoked_at
  )
  INSERT INTO control.platform_administrator_session_audit(session_id,event_type,occurred_at)
   SELECT id,'revoked',revoked_at FROM denied;
 END IF;
 RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION control.apply_platform_administrator_logout(text,text,text,text)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE OR REPLACE FUNCTION control.issue_platform_administrator_session(p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_grant uuid; v_barrier timestamptz; v_row control.platform_administrator_sessions%ROWTYPE; v_now timestamptz; v_id uuid;
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_auth IS NULL
 OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)='' THEN RETURN NULL; END IF;
 -- Serialize with signed provider logout even when no grant/session exists.
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52431));
 IF EXISTS(SELECT 1 FROM control.platform_administrator_logout_barriers
 WHERE issuer=p_issuer AND subject=p_subject AND provider_session_id=p_sid) THEN RETURN NULL; END IF;
 -- One grant lock also serializes issue, disable and self-revocation.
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
 AND NOT EXISTS(SELECT 1 FROM control.platform_administrator_logout_barriers b
 WHERE b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid)
 AND (g.reauthenticate_after IS NULL OR p_auth>g.reauthenticate_after)
 AND s.authenticated_at=p_auth AND s.issued_at<=clock_timestamp()
 AND p_auth<=clock_timestamp() AND p_auth>clock_timestamp()-interval '12 hours'
 AND s.expires_at>clock_timestamp() AND s.revoked_at IS NULL
$fn$;

REVOKE ALL ON FUNCTION control.issue_platform_administrator_session(text,text,text,timestamptz),
 control.resolve_platform_administrator_session(text,text,text,timestamptz)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(31,'administrator_provider_logout');
\endif
COMMIT;
