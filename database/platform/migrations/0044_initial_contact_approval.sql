-- Separate explicit initial-contact approval authority. Recovery operator
-- privileges alone do not authorize a new contact. No public grants.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=44 AND name='initial_contact_approval') AS already_applied \gset
\if :already_applied
\echo 'Migration 0044 already applied.'
\else
CREATE TABLE control.initial_contact_approver_grants (
 grant_id uuid NOT NULL REFERENCES control.platform_administrator_grants(id) ON DELETE RESTRICT,
 scope_id uuid NOT NULL,
 PRIMARY KEY(grant_id,scope_id)
);
ALTER TABLE control.initial_security_contact_candidates ADD COLUMN approved_by_session_id uuid
 REFERENCES control.platform_administrator_sessions(id) ON DELETE RESTRICT;
REVOKE ALL ON TABLE control.initial_contact_approver_grants
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.resolve_initial_contact_approver(p_actor_issuer text,p_actor_subject text,p_actor_sid text,
 p_actor_auth timestamptz,p_issuer text,p_subject text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_grant uuid; v_scope uuid;
BEGIN
 IF p_actor_auth IS NULL OR p_actor_auth<=clock_timestamp()-interval '5 minutes'
 OR p_actor_auth>clock_timestamp() OR (p_actor_issuer=p_issuer AND p_actor_subject=p_subject)
 THEN RETURN NULL; END IF;
 v_actor:=control.resolve_platform_administrator_session(p_actor_issuer,p_actor_subject,p_actor_sid,p_actor_auth);
 IF v_actor IS NULL THEN RETURN NULL; END IF;
 SELECT s.grant_id INTO v_grant FROM control.platform_administrator_sessions s
 JOIN control.platform_administrator_grants g ON g.id=s.grant_id
 WHERE s.id=v_actor AND g.is_active AND s.revoked_at IS NULL FOR SHARE OF s,g;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT scope_id INTO v_scope FROM control.lock_security_subject(p_issuer,p_subject);
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM 1 FROM control.initial_contact_approver_grants g WHERE g.grant_id=v_grant AND g.scope_id=v_scope FOR SHARE;
 IF NOT FOUND OR control.resolve_platform_administrator_session(p_actor_issuer,p_actor_subject,p_actor_sid,p_actor_auth) IS DISTINCT FROM v_actor
 OR EXISTS(SELECT 1 FROM control.identity_security_contacts c WHERE c.issuer=p_issuer AND c.subject=p_subject)
 OR EXISTS(SELECT 1 FROM control.identity_recovery_cases r WHERE r.issuer=p_issuer AND r.subject=p_subject AND r.completed_at IS NULL)
 THEN RETURN NULL; END IF;
 RETURN v_actor;
END
$fn$;
CREATE FUNCTION control.approve_initial_security_contact(p_candidate uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text,
 p_actor_auth timestamptz,p_issuer text,p_subject text,p_email text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid;
BEGIN
 IF p_candidate IS NULL OR p_candidate='00000000-0000-0000-0000-000000000000'
 OR p_email IS NULL OR char_length(p_email) NOT BETWEEN 3 AND 254
 OR p_email ~ '[[:cntrl:][:space:]]' OR position('@' in p_email)<=1 THEN RETURN false; END IF;
 v_actor:=control.resolve_initial_contact_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_actor_auth,p_issuer,p_subject);
 IF v_actor IS NULL THEN RETURN false; END IF;
 INSERT INTO control.initial_security_contact_candidates(id,issuer,subject,email,approval_evidence,approved_by_session_id)
 VALUES(p_candidate,p_issuer,p_subject,p_email,gen_random_uuid(),v_actor) ON CONFLICT DO NOTHING;
 IF FOUND THEN RETURN true; END IF;
 -- Exact same authorized approval only; never change destination or actor.
 RETURN EXISTS(SELECT 1 FROM control.initial_security_contact_candidates c
 WHERE c.id=p_candidate AND c.issuer=p_issuer AND c.subject=p_subject
 AND c.email=p_email AND c.approved_by_session_id=v_actor);
END
$fn$;
REVOKE ALL ON FUNCTION control.resolve_initial_contact_approver(text,text,text,timestamptz,text,text),
 control.approve_initial_security_contact(uuid,text,text,text,timestamptz,text,text,text)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(44,'initial_contact_approval');
\endif
COMMIT;
