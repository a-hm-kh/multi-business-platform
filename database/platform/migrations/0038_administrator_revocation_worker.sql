-- Missing signed callbacks must not keep an exact revoked provider session
-- alive. Independently verified absence is a separate observation, not a
-- fabricated signed event. All local denial barriers remain permanent.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=38 AND name='administrator_revocation_worker') AS already_applied \gset
\if :already_applied
\echo 'Migration 0038 already applied.'
\else
ALTER TABLE control.platform_administrator_revocation_reconciliation
 ADD COLUMN attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0),
 ADD COLUMN lease_id uuid,
 ADD COLUMN lease_until timestamptz,
 ADD COLUMN provider_absence_observed_at timestamptz,
 ADD CONSTRAINT ck_admin_revocation_lease CHECK((lease_id IS NULL)=(lease_until IS NULL)),
 ADD CONSTRAINT ck_admin_revocation_absence CHECK(provider_absence_observed_at IS NULL OR provider_absence_observed_at>=queued_at);

-- A single durable claim, per trusted configured issuer. The worker does not
-- take user input for a subject or sid. No provider call under DB locks.
CREATE FUNCTION control.claim_administrator_revocation(p_issuer text)
RETURNS TABLE(session_id uuid,lease_id uuid,issuer text,subject text,provider_session_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 RETURN QUERY WITH picked AS (
  SELECT q.session_id FROM control.platform_administrator_revocation_reconciliation q
  JOIN control.platform_administrator_sessions s ON s.id=q.session_id
  JOIN control.platform_administrator_grants g ON g.id=s.grant_id
  WHERE g.issuer=p_issuer AND p_issuer ~ '/realms/platform-admin$'
  AND s.revoked_at IS NOT NULL AND q.observed_at IS NULL AND q.provider_absence_observed_at IS NULL
  AND (q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
  ORDER BY q.queued_at,q.session_id LIMIT 1 FOR UPDATE OF q SKIP LOCKED
 ), claimed AS (
  UPDATE control.platform_administrator_revocation_reconciliation q
  SET lease_id=gen_random_uuid(),lease_until=clock_timestamp()+interval '2 minutes',attempts=q.attempts+1
  FROM picked p WHERE q.session_id=p.session_id RETURNING q.session_id,q.lease_id
 ) SELECT c.session_id,c.lease_id,g.issuer,g.subject,s.provider_session_id FROM claimed c
 JOIN control.platform_administrator_sessions s ON s.id=c.session_id
 JOIN control.platform_administrator_grants g ON g.id=s.grant_id;
END
$fn$;

-- Only the dedicated worker may attest exact independently read absence.
-- A stale lease, wrong tuple or still-live local session cannot be accepted.
-- Callback receipt may arrive before or after this acknowledgement.
CREATE FUNCTION control.observe_administrator_provider_absence(p_session uuid,p_lease uuid,p_issuer text,p_subject text,p_sid text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 UPDATE control.platform_administrator_revocation_reconciliation q
 SET provider_absence_observed_at=greatest(clock_timestamp(),q.queued_at),lease_id=NULL,lease_until=NULL
 FROM control.platform_administrator_sessions s JOIN control.platform_administrator_grants g ON g.id=s.grant_id
 WHERE q.session_id=p_session AND s.id=q.session_id AND q.lease_id=p_lease AND q.lease_until>clock_timestamp()
 AND q.provider_absence_observed_at IS NULL AND s.revoked_at IS NOT NULL
 AND g.issuer=p_issuer AND g.subject=p_subject AND s.provider_session_id=p_sid;
 RETURN FOUND;
END
$fn$;
REVOKE ALL ON FUNCTION control.claim_administrator_revocation(text),control.observe_administrator_provider_absence(uuid,uuid,text,text,text)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(38,'administrator_revocation_worker');
\endif
COMMIT;
