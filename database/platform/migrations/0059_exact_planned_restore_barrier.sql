-- Exact planned-restore cutover: separately verified archive and live state
-- are prerequisites at the offline command boundary. This capability never
-- clears a provider gap, reactivates an account or changes business shifts.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=59 AND name='exact_planned_restore_barrier') AS already_applied \gset
\if :already_applied
\echo 'Migration 0059 already applied.'
\else
CREATE TABLE control.exact_restore_release_barriers(
 generation bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 release_id uuid NOT NULL UNIQUE CHECK(release_id<>'00000000-0000-0000-0000-000000000000'),
 incident_id uuid NOT NULL UNIQUE CHECK(incident_id<>'00000000-0000-0000-0000-000000000000'),
 manifest_digest bytea NOT NULL CHECK(octet_length(manifest_digest)=32),
 cutoff timestamptz NOT NULL,
 prepared_by name NOT NULL
);
REVOKE ALL ON TABLE control.exact_restore_release_barriers FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
CREATE FUNCTION control.read_exact_restore_release_marker()
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT b.release_id FROM control.exact_restore_release_barriers b ORDER BY b.generation DESC LIMIT 1
$fn$;
CREATE FUNCTION control.prepare_exact_restore_release(p_release uuid,p_incident uuid,p_manifest bytea,
 p_previous uuid,p_business text,p_business_epoch uuid,p_business_head bigint,p_business_anchor uuid,
 p_admin text,p_admin_epoch uuid,p_admin_head bigint,p_admin_anchor uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_now timestamptz; v_owner record;
BEGIN
 IF session_user<>'platform_exact_restore_barrier_runtime'
 OR p_release IS NULL OR p_release='00000000-0000-0000-0000-000000000000'
 OR p_incident IS NULL OR p_incident='00000000-0000-0000-0000-000000000000'
 OR p_manifest IS NULL OR octet_length(p_manifest)<>32
 OR p_business IS NULL OR p_business !~ '/realms/business$' OR p_admin IS NULL OR p_admin !~ '/realms/platform-admin$'
 THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(99325002);
 PERFORM pg_advisory_xact_lock(hashtextextended(p_business,52446));
 PERFORM pg_advisory_xact_lock(hashtextextended(p_admin,52446));
 IF control.read_exact_restore_release_marker() IS DISTINCT FROM p_previous
 OR EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines)
 OR (SELECT count(*) FROM control.provider_journal_checkpoints)<>2
 OR NOT EXISTS(SELECT 1 FROM control.provider_journal_checkpoints c WHERE c.issuer=p_business AND c.epoch=p_business_epoch
 AND c.head=p_business_head AND c.anchor=p_business_anchor)
 OR NOT EXISTS(SELECT 1 FROM control.provider_journal_checkpoints c WHERE c.issuer=p_admin AND c.epoch=p_admin_epoch
 AND c.head=p_admin_head AND c.anchor=p_admin_anchor)
 THEN RETURN false; END IF;
 -- A trusted offline operator must keep all writers stopped throughout
 -- verification and cutover. The witness fence remains committed until
 -- this barrier commits; no stale checkpoint can make protected access ready.
 v_now:=clock_timestamp();
 FOR v_owner IN SELECT a.organization_id,o.account_id,o.issuer,o.subject,o.designation_at
    FROM control.owner_provider_mfa_observations o JOIN control.identity_accounts a ON a.id=o.account_id
    ORDER BY o.account_id
 LOOP
   IF NOT control.invalidate_owner_provider_mfa_observation(v_owner.organization_id,v_owner.account_id,
    v_owner.issuer,v_owner.subject,v_owner.designation_at,'policy_drift_or_unavailable')
   THEN RAISE EXCEPTION 'Owner policy invalidation failed'; END IF;
 END LOOP;
 UPDATE control.identity_accounts SET credential_reauthenticate_after=greatest(credential_reauthenticate_after,v_now);
 UPDATE control.platform_administrator_grants SET credential_reauthenticate_after=greatest(credential_reauthenticate_after,v_now);
 WITH denied AS (
   UPDATE control.customer_sessions SET revoked_at=greatest(v_now,issued_at) WHERE revoked_at IS NULL RETURNING id,revoked_at
 ) INSERT INTO control.session_lifecycle_audit(session_id,event_type,occurred_at)
 SELECT id,'revoked',revoked_at FROM denied ON CONFLICT(session_id,event_type) DO NOTHING;
 WITH denied AS (
   UPDATE control.platform_administrator_sessions SET revoked_at=greatest(v_now,issued_at) WHERE revoked_at IS NULL RETURNING id,revoked_at
 ) INSERT INTO control.platform_administrator_session_audit(session_id,event_type,occurred_at)
 SELECT id,'revoked',revoked_at FROM denied ON CONFLICT(session_id,event_type) DO NOTHING;
 UPDATE control.provider_journal_checkpoints SET observed_at=NULL;
 INSERT INTO control.exact_restore_release_barriers(release_id,incident_id,manifest_digest,cutoff,prepared_by)
 VALUES(p_release,p_incident,p_manifest,v_now,session_user);
 RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION control.read_exact_restore_release_marker(),
 control.prepare_exact_restore_release(uuid,uuid,bytea,uuid,text,uuid,bigint,uuid,text,uuid,bigint,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(59,'exact_planned_restore_barrier');
\endif
COMMIT;
