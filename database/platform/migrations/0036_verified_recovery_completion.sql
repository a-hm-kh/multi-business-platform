-- A password update in Keycloak can retain the existing credential UUID.
-- Require a strictly newer provider-observed credential timestamp and fresh
-- authenticated target, rather than treating a UUID change as the proof.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=36 AND name='verified_recovery_completion') AS already_applied \gset
\if :already_applied
\echo 'Migration 0036 already applied.'
\else
ALTER TABLE control.identity_recovery_cases ADD COLUMN credential_observed_created_at timestamptz;
DO $ddl$
DECLARE old_name text; matches integer;
BEGIN
 SELECT count(*),min(conname::text) INTO matches,old_name FROM pg_constraint
 WHERE conrelid='control.identity_recovery_cases'::regclass AND contype='c'
 AND pg_get_constraintdef(oid) LIKE '%replacement_credential <> baseline_credential%';
 IF matches<>1 THEN RAISE EXCEPTION 'Unexpected recovery completion constraint'; END IF;
 EXECUTE format('ALTER TABLE control.identity_recovery_cases DROP CONSTRAINT %I',old_name);
END
$ddl$;
-- Preserve historical evidence without manufacturing a credential timestamp.
-- New completion path below always records the verified timestamp.
ALTER TABLE control.identity_recovery_cases ADD CONSTRAINT ck_identity_recovery_completion_evidence CHECK(
 (completed_at IS NULL AND replacement_credential IS NULL AND completion_auth IS NULL AND credential_observed_created_at IS NULL)
 OR (completed_at IS NOT NULL AND replacement_credential IS NOT NULL
 AND completion_auth IS NOT NULL AND dispatch_started_at IS NOT NULL
 AND completion_auth>begun_at AND completed_at>=completion_auth
 AND ((credential_observed_created_at IS NULL AND replacement_credential<>baseline_credential)
 OR (credential_observed_created_at>dispatch_started_at AND credential_observed_created_at<completion_auth)))
);
CREATE OR REPLACE FUNCTION control.complete_identity_recovery(p_id uuid,p_issuer text,p_subject text,p_auth timestamptz,p_mfa boolean,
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
 IF v_row.completed_at IS NOT NULL THEN RETURN v_row.replacement_credential=p_new_credential AND v_row.completion_auth=p_auth AND v_row.email=p_email
 AND v_row.credential_observed_created_at=p_credential_created; END IF;
 v_now:=clock_timestamp();
 IF v_row.dispatch_started_at IS NULL 
 OR p_email IS DISTINCT FROM v_row.email OR p_credential_created<=v_row.dispatch_started_at OR p_credential_created>=p_auth
 OR p_auth>v_now OR p_auth<=v_now-interval '5 minutes' OR p_auth<=v_row.begun_at
 THEN RETURN false; END IF;
 UPDATE control.identity_recovery_cases SET completed_at=v_now,replacement_credential=p_new_credential,completion_auth=p_auth,credential_observed_created_at=p_credential_created WHERE id=p_id;
 PERFORM control.invalidate_security_subject(p_issuer,p_subject);
 PERFORM control.append_security_notice(p_issuer,p_subject,p_id::text,'recovery_completed',v_row.email);
 RETURN true;
END
$fn$;

REVOKE ALL ON FUNCTION control.complete_identity_recovery(uuid,text,text,timestamptz,boolean,text,uuid,timestamptz)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(36,'verified_recovery_completion');
\endif
COMMIT;
