-- Self-service administrator session management only. No power to create,
-- suspend, reactivate, or manage another administrator grant.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=32 AND name='administrator_session_management') AS already_applied \gset
\if :already_applied
\echo 'Migration 0032 already applied.'
\else
CREATE TABLE control.platform_administrator_session_management_audit (
 target_session_id uuid PRIMARY KEY REFERENCES control.platform_administrator_sessions(id) ON DELETE RESTRICT,
 actor_session_id uuid NOT NULL REFERENCES control.platform_administrator_sessions(id) ON DELETE RESTRICT,
 occurred_at timestamptz NOT NULL
);
REVOKE ALL ON TABLE control.platform_administrator_session_management_audit
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.list_own_platform_administrator_sessions(p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_grant uuid; v_actor uuid; v_now timestamptz;
BEGIN
 SELECT id INTO v_grant FROM control.platform_administrator_grants
 WHERE issuer=p_issuer AND subject=p_subject AND is_active FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 v_actor:=control.resolve_platform_administrator_session(p_issuer,p_subject,p_sid,p_auth);
 IF v_actor IS NULL THEN RETURN NULL; END IF;
 v_now:=clock_timestamp();
 RETURN (SELECT coalesce(jsonb_agg(jsonb_build_object(
   'id',s.id,'authenticatedAt',s.authenticated_at,'issuedAt',s.issued_at,'expiresAt',s.expires_at,'current',s.id=v_actor)
   ORDER BY s.issued_at DESC,s.id),'[]'::jsonb)::text
  FROM control.platform_administrator_sessions s
  WHERE s.grant_id=v_grant AND s.revoked_at IS NULL AND s.expires_at>v_now
   AND s.issued_at<=v_now AND s.authenticated_at<=v_now);
END
$fn$;

CREATE FUNCTION control.revoke_own_platform_administrator_session(p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_target uuid)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_grant uuid; v_actor uuid; v_now timestamptz;
BEGIN
 IF p_target IS NULL THEN RETURN NULL; END IF;
 -- Same grant lock as issue, disable, logout and self-revocation.
 -- No provider call under lock. A signed callback still serializes with this mutation.
 SELECT id INTO v_grant FROM control.platform_administrator_grants
 WHERE issuer=p_issuer AND subject=p_subject AND is_active FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 v_actor:=control.resolve_platform_administrator_session(p_issuer,p_subject,p_sid,p_auth);
 IF v_actor IS NULL THEN RETURN NULL; END IF;
 v_now:=clock_timestamp();
 UPDATE control.platform_administrator_sessions SET revoked_at=greatest(v_now,issued_at)
 WHERE id=p_target AND grant_id=v_grant AND revoked_at IS NULL AND expires_at>v_now;
 IF NOT FOUND THEN RETURN NULL; END IF;
 INSERT INTO control.platform_administrator_session_audit(session_id,event_type,occurred_at)
 VALUES(p_target,'revoked',v_now);
 INSERT INTO control.platform_administrator_session_management_audit(target_session_id,actor_session_id,occurred_at)
 VALUES(p_target,v_actor,v_now);
 RETURN p_target;
END
$fn$;
REVOKE ALL ON FUNCTION control.list_own_platform_administrator_sessions(text,text,text,timestamptz),
 control.revoke_own_platform_administrator_session(text,text,text,timestamptz,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(32,'administrator_session_management');
\endif
COMMIT;
