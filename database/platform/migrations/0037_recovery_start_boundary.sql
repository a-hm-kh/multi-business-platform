-- Pre-authorize the exact target before any provider lookup; revalidate
-- under the existing begin transaction and bind the independently read email.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=37 AND name='recovery_start_boundary') AS already_applied \gset
\if :already_applied
\echo 'Migration 0037 already applied.'
\else
CREATE FUNCTION control.resolve_recovery_start_target(p_actor_issuer text,p_actor_subject text,p_actor_sid text,p_actor_auth timestamptz,
 p_issuer text,p_subject text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_grant uuid; v_scope uuid; v_email text;
BEGIN
 IF p_actor_auth IS NULL OR p_actor_auth<=clock_timestamp()-interval '5 minutes'
 OR (p_actor_issuer=p_issuer AND p_actor_subject=p_subject) THEN RETURN NULL; END IF;
 v_actor:=control.resolve_platform_administrator_session(p_actor_issuer,p_actor_subject,p_actor_sid,p_actor_auth);
 IF v_actor IS NULL THEN RETURN NULL; END IF;
 SELECT s.grant_id INTO v_grant FROM control.platform_administrator_sessions s
 JOIN control.platform_administrator_grants g ON g.id=s.grant_id WHERE s.id=v_actor AND g.is_active AND s.revoked_at IS NULL FOR SHARE OF s,g;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT scope_id INTO v_scope FROM control.lock_security_subject(p_issuer,p_subject);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM control.platform_recovery_operator_grants WHERE grant_id=v_grant AND scope_id=v_scope)
 OR control.resolve_platform_administrator_session(p_actor_issuer,p_actor_subject,p_actor_sid,p_actor_auth) IS DISTINCT FROM v_actor THEN RETURN NULL; END IF;
 SELECT email INTO v_email FROM control.identity_security_contacts WHERE issuer=p_issuer AND subject=p_subject;
 RETURN v_email;
END
$fn$;
CREATE FUNCTION control.begin_verified_identity_recovery(p_id uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text,
 p_actor_auth timestamptz,p_issuer text,p_subject text,p_email text,p_baseline uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_email text;
BEGIN
 -- Compare the independently observed email after locking the target. The
 -- legacy begin routine remains internal to this server-owned capability.
 v_email:=control.resolve_recovery_start_target(p_actor_issuer,p_actor_subject,p_actor_sid,p_actor_auth,p_issuer,p_subject);
 IF v_email IS NULL OR p_email IS DISTINCT FROM v_email THEN RETURN false; END IF;
 RETURN control.begin_identity_recovery(p_id,p_actor_issuer,p_actor_subject,p_actor_sid,p_actor_auth,p_issuer,p_subject,p_baseline);
END
$fn$;
REVOKE ALL ON FUNCTION control.resolve_recovery_start_target(text,text,text,timestamptz,text,text),
 control.begin_verified_identity_recovery(uuid,text,text,text,timestamptz,text,text,text,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(37,'recovery_start_boundary');
\endif
COMMIT;
