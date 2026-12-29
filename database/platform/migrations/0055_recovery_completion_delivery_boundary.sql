-- A claimed-but-undelivered recovery cannot be completed. Preserve the
-- historical rows and their evidence without manufacturing a receipt.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=55 AND name='recovery_completion_delivery_boundary') AS already_applied \gset
\if :already_applied
\echo 'Migration 0055 already applied.'
\else
CREATE FUNCTION control.require_verified_recovery_delivery_before_completion() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NEW.completed_at IS NOT NULL AND OLD.completed_at IS NULL THEN
  IF NEW.dispatch_observed_at IS NULL OR NOT EXISTS(
   SELECT 1 FROM control.provider_recovery_delivery_permits p WHERE p.recovery_id=NEW.id
   AND p.consumed_at IS NOT NULL AND p.delivered_at IS NOT NULL
   AND p.delivered_at<=NEW.completed_at)
  OR EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=NEW.issuer)
  THEN RAISE EXCEPTION 'Verified recovery delivery and eligible issuer required' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER recovery_completion_requires_verified_delivery BEFORE UPDATE OF completed_at ON control.identity_recovery_cases
 FOR EACH ROW EXECUTE FUNCTION control.require_verified_recovery_delivery_before_completion();
REVOKE ALL ON FUNCTION control.require_verified_recovery_delivery_before_completion()
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(55,'recovery_completion_delivery_boundary');
\endif
COMMIT;
