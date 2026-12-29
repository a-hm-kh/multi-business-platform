-- Read-only exact observation comparison for the owner-policy audit worker.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=49 AND name='owner_policy_drift_audit') AS already_applied \gset
\if :already_applied
\echo 'Migration 0049 already applied.'
\else
CREATE FUNCTION control.matches_owner_provider_mfa_observation(p_org uuid,p_account uuid,p_issuer text,p_subject text,p_designation timestamptz,p_role uuid)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT EXISTS(
 SELECT 1 FROM control.resolve_owner_provider_mfa_target(p_org,p_account,p_issuer) t
 JOIN control.owner_provider_mfa_observations e ON e.account_id=p_account
 WHERE t.subject=p_subject AND t.designation_at=p_designation AND e.issuer=p_issuer
 AND e.subject=p_subject AND e.designation_at=p_designation AND e.provider_role_id=p_role
 )
$fn$;
REVOKE ALL ON FUNCTION control.matches_owner_provider_mfa_observation(uuid,uuid,text,text,timestamptz,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(49,'owner_policy_drift_audit');
\endif
COMMIT;
