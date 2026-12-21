-- Select only an undispatched case in the worker's configured realm.
-- Dispatch intent is irreversible: a timeout is not permission to resend.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=41 AND name='recovery_dispatch_queue') AS already_applied \gset
\if :already_applied
\echo 'Migration 0041 already applied.'
\else
CREATE FUNCTION control.claim_next_identity_recovery_dispatch(p_issuer text)
RETURNS TABLE(recovery_id uuid,issuer text,subject text,email text,baseline_credential uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_issuer IS NULL OR p_issuer !~ '/realms/(business|platform-admin)$' THEN RETURN; END IF;
 RETURN QUERY WITH picked AS (
  SELECT r.id FROM control.identity_recovery_cases r
  WHERE r.issuer=p_issuer AND r.dispatch_started_at IS NULL AND r.completed_at IS NULL
  ORDER BY r.begun_at,r.id LIMIT 1 FOR UPDATE SKIP LOCKED
 ), claimed AS (
  UPDATE control.identity_recovery_cases r SET dispatch_started_at=clock_timestamp()
  FROM picked p WHERE r.id=p.id AND r.dispatch_started_at IS NULL AND r.completed_at IS NULL
  RETURNING r.id,r.issuer,r.subject,r.email,r.baseline_credential
 ) SELECT c.id,c.issuer,c.subject,c.email,c.baseline_credential FROM claimed c;
END
$fn$;
REVOKE ALL ON FUNCTION control.claim_next_identity_recovery_dispatch(text)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(41,'recovery_dispatch_queue');
\endif
COMMIT;
