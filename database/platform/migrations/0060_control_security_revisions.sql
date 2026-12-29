-- Local security mutations must not disappear behind an unchanged provider
-- journal head. One independently witnessed revision per committed transaction.
-- Minimal continuity evidence only: not a reconstruction of lost row values.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS(SELECT 1 FROM control.schema_migrations WHERE version=60 AND name='control_security_revisions') AS already_applied \gset
\if :already_applied
\echo 'Migration 0060 already applied.'
\else
CREATE TABLE control.security_revision_state(
 singleton boolean PRIMARY KEY CHECK(singleton),
 epoch uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
 head bigint NOT NULL DEFAULT 0 CHECK(head>=0),
 anchor uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 last_xid bigint,
 CHECK((head=0)=(anchor='00000000-0000-0000-0000-000000000000'))
);
INSERT INTO control.security_revision_state(singleton) VALUES(true);
CREATE TABLE control.security_revision_entries(
 seq bigint PRIMARY KEY CHECK(seq>0),
 entry_id uuid NOT NULL UNIQUE,
 prior_anchor uuid NOT NULL,
 occurred_at timestamptz NOT NULL
);
-- Freeze the coverage set. New security tables need a reviewed migration;
-- missing or disabled triggers make the runtime gate unhealthy.
CREATE TABLE control.security_revision_coverage(table_name name PRIMARY KEY);
REVOKE ALL ON TABLE control.security_revision_state,control.security_revision_entries,control.security_revision_coverage
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.capture_security_revision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE s control.security_revision_state%ROWTYPE; v_id uuid; v_xid bigint:=txid_current();
BEGIN
 -- Deferred until commit, so ordinary account/grant mutations finish first.
 -- A rolled back transaction cannot leave an externally retainable revision.
 SELECT * INTO STRICT s FROM control.security_revision_state WHERE singleton FOR UPDATE;
 IF s.last_xid IS NOT DISTINCT FROM v_xid THEN RETURN NULL; END IF;
 v_id:=gen_random_uuid();
 INSERT INTO control.security_revision_entries(seq,entry_id,prior_anchor,occurred_at)
 VALUES(s.head+1,v_id,s.anchor,clock_timestamp());
 UPDATE control.security_revision_state SET head=s.head+1,anchor=v_id,last_xid=v_xid WHERE singleton;
 RETURN NULL;
END
$fn$;
CREATE FUNCTION control.reject_security_revision_truncate() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN RAISE EXCEPTION 'Truncation of identity/control state prohibited'; END
$fn$;
-- The journal checkpoint and owner audit timestamp are positive freshness
-- observations, not local identity grants. Their security mutations also
-- change tracked entries/observations/quarantines. No heartbeat-only loop.
INSERT INTO control.security_revision_coverage(table_name)
 SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='control' AND c.relkind='r'
 AND c.relname NOT IN ('schema_migrations','provider_journal_checkpoints','owner_provider_policy_audits',
 'security_revision_state','security_revision_entries','security_revision_coverage');
DO $install$
DECLARE t name;
BEGIN
 FOR t IN SELECT table_name FROM control.security_revision_coverage ORDER BY table_name LOOP
  EXECUTE format('CREATE CONSTRAINT TRIGGER shift_security_revision AFTER INSERT OR UPDATE OR DELETE ON control.%I DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION control.capture_security_revision()',t);
  EXECUTE format('CREATE TRIGGER shift_security_revision_no_truncate BEFORE TRUNCATE ON control.%I FOR EACH STATEMENT EXECUTE FUNCTION control.reject_security_revision_truncate()',t);
 END LOOP;
END
$install$;
CREATE FUNCTION control.security_revision_capture_healthy() RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT NOT EXISTS(
  (SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
   WHERE n.nspname='control' AND c.relkind='r'
   AND c.relname NOT IN ('schema_migrations','provider_journal_checkpoints','owner_provider_policy_audits',
    'security_revision_state','security_revision_entries','security_revision_coverage')
   EXCEPT SELECT table_name FROM control.security_revision_coverage)
  UNION ALL
  (SELECT table_name FROM control.security_revision_coverage
   EXCEPT SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
   WHERE n.nspname='control' AND c.relkind='r' AND c.relpersistence='p'
   AND EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=c.oid AND t.tgname='shift_security_revision'
    AND t.tgenabled IN ('O','A') AND t.tgfoid='control.capture_security_revision()'::regprocedure
    AND t.tgtype=29 AND t.tgdeferrable AND t.tginitdeferred)
   AND EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=c.oid AND t.tgname='shift_security_revision_no_truncate'
    AND t.tgenabled IN ('O','A') AND t.tgfoid='control.reject_security_revision_truncate()'::regprocedure AND t.tgtype=34)))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='control' AND c.relkind IN ('p','f','m'))
 AND EXISTS(SELECT 1 FROM control.security_revision_coverage WHERE table_name='identity_accounts')
 AND EXISTS(SELECT 1 FROM control.security_revision_coverage WHERE table_name='platform_administrator_grants')
 AND EXISTS(SELECT 1 FROM control.security_revision_coverage WHERE table_name='provider_logout_receipts')
$fn$;
CREATE FUNCTION control.read_security_revision_head()
RETURNS TABLE(epoch uuid,head bigint,anchor uuid,healthy boolean)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT s.epoch,s.head,s.anchor,control.security_revision_capture_healthy()
 AND (SELECT count(*) FROM control.security_revision_entries)=s.head
 AND (s.head=0 OR EXISTS(SELECT 1 FROM control.security_revision_entries e WHERE e.seq=s.head AND e.entry_id=s.anchor))
 FROM control.security_revision_state s WHERE s.singleton
$fn$;
CREATE FUNCTION control.read_security_revision_anchor(p_seq bigint) RETURNS uuid
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT CASE WHEN p_seq=0 THEN '00000000-0000-0000-0000-000000000000'::uuid
 ELSE (SELECT entry_id FROM control.security_revision_entries WHERE seq=p_seq) END
$fn$;
CREATE FUNCTION control.read_security_revisions(p_after bigint)
RETURNS TABLE(seq bigint,entry_id uuid,prior_anchor uuid,occurred_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT e.seq,e.entry_id,e.prior_anchor,e.occurred_at FROM control.security_revision_entries e
 WHERE p_after>=0 AND e.seq>p_after ORDER BY e.seq LIMIT 128
$fn$;
REVOKE ALL ON FUNCTION control.capture_security_revision(),control.reject_security_revision_truncate(),
 control.security_revision_capture_healthy(),control.read_security_revision_head(),
 control.read_security_revision_anchor(bigint),control.read_security_revisions(bigint)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(60,'control_security_revisions');
\endif
COMMIT;
