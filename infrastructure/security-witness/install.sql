-- Dedicated independently retained witness database. NEVER restore this
-- database from the same recovery set as control or Keycloak.
-- Disposable only. Create the four separate LOGIN roles outside this file.
\set ON_ERROR_STOP on
BEGIN;
DO $guard$
DECLARE role_name text;
BEGIN
 IF current_database()<>'platform_security_witness' THEN RAISE EXCEPTION 'Wrong witness database'; END IF;
 FOREACH role_name IN ARRAY ARRAY['platform_witness_reader','platform_witness_mirror','platform_witness_bootstrap','platform_witness_incident']
 LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=role_name AND rolcanlogin AND NOT rolsuper
   AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolinherit AND NOT rolreplication AND NOT rolbypassrls)
   OR EXISTS(SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member OR r.oid=m.roleid WHERE r.rolname=role_name)
  THEN RAISE EXCEPTION 'Unsafe or missing independent witness role'; END IF;
 END LOOP;
END
$guard$;
CREATE SCHEMA witness;
REVOKE ALL ON SCHEMA witness FROM PUBLIC;
CREATE TABLE witness.streams(
 issuer text COLLATE "C" PRIMARY KEY CHECK(issuer ~ '^http://127[.]0[.]0[.]1:[0-9]{1,5}/realms/(business|platform-admin)$'),
 epoch uuid NOT NULL CHECK(epoch<>'00000000-0000-0000-0000-000000000000'),
 head bigint NOT NULL DEFAULT 0 CHECK(head>=0),
 anchor uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK((head=0)=(anchor='00000000-0000-0000-0000-000000000000'))
);
CREATE TABLE witness.entries(
 issuer text COLLATE "C" NOT NULL REFERENCES witness.streams(issuer),
 seq bigint NOT NULL CHECK(seq>0),
 entry_id uuid NOT NULL UNIQUE CHECK(entry_id<>'00000000-0000-0000-0000-000000000000'),
 prior_anchor uuid NOT NULL,
 subject text COLLATE "C",
 kind text NOT NULL CHECK(kind IN ('password_changed','recovery_contact_changed','provider_account_changed','policy_changed')),
 occurred_at timestamptz NOT NULL,
 retained_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(issuer,seq),
 CHECK((kind='policy_changed' AND subject IS NULL) OR
 (kind<>'policy_changed' AND subject IS NOT NULL AND subject ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'))
);
-- An independently committed restoration fence applies to BOTH realms.
-- No automatic clearing and no writable flag exposed to application roles.
CREATE TABLE witness.restore_fences(
 incident_id uuid PRIMARY KEY CHECK(incident_id<>'00000000-0000-0000-0000-000000000000'),
 opened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 reason text NOT NULL CHECK(reason IN ('planned_restore','history_mismatch','unavailable_evidence'))
);
REVOKE ALL ON ALL TABLES IN SCHEMA witness FROM PUBLIC;

CREATE FUNCTION witness.register_stream(p_issuer text,p_epoch uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF session_user<>'platform_witness_bootstrap' OR p_epoch IS NULL OR p_epoch='00000000-0000-0000-0000-000000000000'
 OR p_issuer IS NULL OR p_issuer !~ '^http://127[.]0[.]0[.]1:[0-9]{1,5}/realms/(business|platform-admin)$'
 THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(99325001);
 -- Idempotent exact registration only. Never change epoch, lower a head,
 -- reuse a registration to erase a fence, or create a missing stream while fenced.
 IF EXISTS(SELECT 1 FROM witness.restore_fences) THEN RETURN false; END IF;
 INSERT INTO witness.streams(issuer,epoch) VALUES(p_issuer,p_epoch) ON CONFLICT DO NOTHING;
 RETURN EXISTS(SELECT 1 FROM witness.streams WHERE issuer=p_issuer AND epoch=p_epoch);
END
$fn$;
CREATE FUNCTION witness.read_head(p_issuer text)
RETURNS TABLE(epoch uuid,head bigint,anchor uuid,fenced boolean)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT s.epoch,s.head,s.anchor,EXISTS(SELECT 1 FROM witness.restore_fences)
 FROM witness.streams s WHERE s.issuer=p_issuer
$fn$;
CREATE FUNCTION witness.read_anchor(p_issuer text,p_seq bigint)
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT CASE WHEN p_seq=0 THEN '00000000-0000-0000-0000-000000000000'::uuid
 ELSE (SELECT e.entry_id FROM witness.entries e WHERE e.issuer=s.issuer AND e.seq=p_seq) END
 FROM witness.streams s WHERE s.issuer=p_issuer
$fn$;

-- Retain every entry before applying the corresponding control DB change.
-- The mirror can append or compare an exact retry, but has no UPDATE/DELETE,
-- head reset, epoch change, restore release or general SQL table access.
CREATE FUNCTION witness.retain_entry(p_issuer text,p_epoch uuid,p_seq bigint,p_id uuid,p_prior uuid,p_subject text,p_kind text,p_time timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE s witness.streams%ROWTYPE;
BEGIN
 IF session_user<>'platform_witness_mirror' OR p_seq IS NULL OR p_seq<=0 OR p_id IS NULL
 OR p_id='00000000-0000-0000-0000-000000000000' OR p_prior IS NULL OR p_epoch IS NULL
 OR p_time IS NULL OR NOT isfinite(p_time) OR p_time>clock_timestamp() OR p_time<=timestamptz '1970-01-01'
 OR p_kind IS NULL OR p_kind NOT IN ('password_changed','recovery_contact_changed','provider_account_changed','policy_changed')
 OR (p_kind='policy_changed' AND p_subject IS NOT NULL)
 OR (p_kind<>'policy_changed' AND (p_subject IS NULL OR p_subject !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'))
 THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock_shared(99325001);
 SELECT * INTO s FROM witness.streams WHERE issuer=p_issuer FOR UPDATE;
 IF NOT FOUND OR s.epoch<>p_epoch THEN RETURN false; END IF;
 IF p_seq<=s.head THEN
  RETURN EXISTS(SELECT 1 FROM witness.entries e WHERE e.issuer=p_issuer AND e.seq=p_seq
   AND e.entry_id=p_id AND e.prior_anchor=p_prior AND e.subject IS NOT DISTINCT FROM p_subject
   AND e.kind=p_kind AND e.occurred_at=p_time);
 END IF;
 IF p_seq<>s.head+1 OR s.anchor<>p_prior OR EXISTS(SELECT 1 FROM witness.restore_fences) THEN RETURN false; END IF;
 INSERT INTO witness.entries(issuer,seq,entry_id,prior_anchor,subject,kind,occurred_at)
 VALUES(p_issuer,p_seq,p_id,p_prior,p_subject,p_kind,p_time);
 UPDATE witness.streams SET head=p_seq,anchor=p_id WHERE issuer=p_issuer;
 RETURN true;
END
$fn$;
CREATE FUNCTION witness.open_restore_fence(p_incident uuid,p_reason text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF session_user<>'platform_witness_incident' OR p_incident IS NULL OR p_incident='00000000-0000-0000-0000-000000000000'
 OR p_reason IS NULL OR p_reason NOT IN ('planned_restore','history_mismatch','unavailable_evidence') THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(99325001);
 INSERT INTO witness.restore_fences(incident_id,reason) VALUES(p_incident,p_reason) ON CONFLICT DO NOTHING;
 RETURN EXISTS(SELECT 1 FROM witness.restore_fences WHERE incident_id=p_incident AND reason=p_reason);
END
$fn$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA witness FROM PUBLIC;
GRANT CONNECT ON DATABASE platform_security_witness TO platform_witness_reader,platform_witness_mirror,platform_witness_bootstrap,platform_witness_incident;
GRANT USAGE ON SCHEMA witness TO platform_witness_reader,platform_witness_mirror,platform_witness_bootstrap,platform_witness_incident;
GRANT EXECUTE ON FUNCTION witness.read_head(text),witness.read_anchor(text,bigint) TO platform_witness_reader,platform_witness_mirror,platform_witness_bootstrap,platform_witness_incident;
GRANT EXECUTE ON FUNCTION witness.register_stream(text,uuid) TO platform_witness_bootstrap;
GRANT EXECUTE ON FUNCTION witness.retain_entry(text,uuid,bigint,uuid,uuid,text,text,timestamptz) TO platform_witness_mirror;
GRANT EXECUTE ON FUNCTION witness.open_restore_fence(uuid,text) TO platform_witness_incident;
COMMIT;
