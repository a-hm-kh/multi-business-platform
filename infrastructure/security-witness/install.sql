-- Dedicated independently retained witness database. NEVER restore this
-- database from the same recovery set as control or Keycloak.
-- Disposable only. Create the eight separate LOGIN roles outside this file.
\set ON_ERROR_STOP on
BEGIN;
DO $guard$
DECLARE role_name text;
BEGIN
 IF current_database()<>'platform_security_witness' THEN RAISE EXCEPTION 'Wrong witness database'; END IF;
 FOREACH role_name IN ARRAY ARRAY['platform_witness_reader','platform_witness_mirror','platform_witness_bootstrap','platform_witness_incident','platform_witness_archive','platform_witness_restore_reviewer','platform_witness_restore_release','platform_witness_control_revision_mirror']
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
-- An append-only reviewed release, never DELETE or UPDATE of the fence.
CREATE TABLE witness.exact_restore_releases(
 generation bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 release_id uuid UNIQUE NOT NULL,
 incident_id uuid UNIQUE NOT NULL REFERENCES witness.restore_fences(incident_id),
 manifest_digest bytea NOT NULL CHECK(octet_length(manifest_digest)=32),
 approved_by name NOT NULL,
 released_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE FUNCTION witness.read_exact_restore_release_marker()
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT r.release_id FROM witness.exact_restore_releases r ORDER BY r.generation DESC LIMIT 1
$fn$;
CREATE FUNCTION witness.active_restore_fence()
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT EXISTS(SELECT 1 FROM witness.restore_fences f WHERE NOT EXISTS(
 SELECT 1 FROM witness.exact_restore_releases r WHERE r.incident_id=f.incident_id))
$fn$;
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
RETURNS TABLE(epoch uuid,head bigint,anchor uuid,fenced boolean,release_marker uuid)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT s.epoch,s.head,s.anchor,witness.active_restore_fence(),witness.read_exact_restore_release_marker()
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
 IF p_seq<>s.head+1 OR s.anchor<>p_prior OR witness.active_restore_fence() THEN RETURN false; END IF;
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

-- Separate archive capability: pin only a cryptographically verified,
-- independently signed archive manifest after an explicit planned fence.
-- The two signers are verified by the offline command; SQL stores the exact
-- digest/key identifiers and verifies the retained witness tuple. This is
-- archive evidence, NOT proof of reconstructed live database state.
CREATE TABLE witness.archive_manifest_pins(
 incident_id uuid PRIMARY KEY REFERENCES witness.restore_fences(incident_id),
 archive_id uuid UNIQUE NOT NULL CHECK(archive_id<>'00000000-0000-0000-0000-000000000000'),
 manifest_digest bytea NOT NULL UNIQUE CHECK(octet_length(manifest_digest)=32),
 signer_one bytea NOT NULL CHECK(octet_length(signer_one)=32),
 signer_two bytea NOT NULL CHECK(octet_length(signer_two)=32 AND signer_two<>signer_one),
 control_digest bytea NOT NULL CHECK(octet_length(control_digest)=32),
 provider_digest bytea NOT NULL CHECK(octet_length(provider_digest)=32 AND provider_digest<>control_digest),
 created_at timestamptz NOT NULL,
 pinned_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE witness.archive_manifest_streams(
 archive_id uuid NOT NULL REFERENCES witness.archive_manifest_pins(archive_id),
 issuer text COLLATE "C" NOT NULL REFERENCES witness.streams(issuer),
 epoch uuid NOT NULL,
 head bigint NOT NULL CHECK(head>=0),
 anchor uuid NOT NULL,
 PRIMARY KEY(archive_id,issuer),
 CHECK((head=0)=(anchor='00000000-0000-0000-0000-000000000000'))
);
REVOKE ALL ON TABLE witness.archive_manifest_pins,witness.archive_manifest_streams FROM PUBLIC;
CREATE FUNCTION witness.pin_archive_manifest(p_incident uuid,p_archive uuid,p_digest bytea,p_signer_one bytea,p_signer_two bytea,
 p_control bytea,p_provider bytea,p_created timestamptz,
 p_business text,p_business_epoch uuid,p_business_head bigint,p_business_anchor uuid,
 p_admin text,p_admin_epoch uuid,p_admin_head bigint,p_admin_anchor uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF session_user<>'platform_witness_archive' OR p_archive IS NULL OR p_archive='00000000-0000-0000-0000-000000000000'
 OR p_digest IS NULL OR octet_length(p_digest)<>32
 OR p_signer_one IS NULL OR octet_length(p_signer_one)<>32
 OR p_signer_two IS NULL OR octet_length(p_signer_two)<>32 OR p_signer_one=p_signer_two
 OR p_control IS NULL OR octet_length(p_control)<>32 OR p_provider IS NULL OR octet_length(p_provider)<>32 OR p_control=p_provider
 OR p_created IS NULL OR NOT isfinite(p_created) OR p_created>clock_timestamp()
 OR p_business IS NULL OR p_business !~ '/realms/business$' OR p_admin IS NULL OR p_admin !~ '/realms/platform-admin$'
 THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(99325001);
 IF NOT EXISTS(SELECT 1 FROM witness.restore_fences f WHERE f.incident_id=p_incident AND f.reason='planned_restore'
 AND p_created>=date_trunc('second',f.opened_at))
 OR NOT EXISTS(SELECT 1 FROM witness.streams s WHERE s.issuer=p_business AND s.epoch=p_business_epoch
 AND s.head=p_business_head AND s.anchor=p_business_anchor)
 OR NOT EXISTS(SELECT 1 FROM witness.streams s WHERE s.issuer=p_admin AND s.epoch=p_admin_epoch
 AND s.head=p_admin_head AND s.anchor=p_admin_anchor)
 THEN RETURN false; END IF;
 INSERT INTO witness.archive_manifest_pins(incident_id,archive_id,manifest_digest,signer_one,signer_two,control_digest,provider_digest,created_at)
 VALUES(p_incident,p_archive,p_digest,p_signer_one,p_signer_two,p_control,p_provider,p_created) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO witness.archive_manifest_streams(archive_id,issuer,epoch,head,anchor)
 VALUES(p_archive,p_business,p_business_epoch,p_business_head,p_business_anchor),
 (p_archive,p_admin,p_admin_epoch,p_admin_head,p_admin_anchor);
 RETURN true;
END
$fn$;
CREATE FUNCTION witness.matches_archive_manifest(p_incident uuid,p_archive uuid,p_digest bytea,p_signer_one bytea,p_signer_two bytea)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT EXISTS(SELECT 1 FROM witness.archive_manifest_pins p WHERE p.incident_id=p_incident AND p.archive_id=p_archive
 AND p.manifest_digest=p_digest AND p.signer_one=p_signer_one AND p.signer_two=p_signer_two
 AND (SELECT count(*) FROM witness.archive_manifest_streams a WHERE a.archive_id=p.archive_id)=2)
$fn$;


-- Version 2 extends the signed artifact pin with complete logical-state
-- fingerprints. Version 1 archives are never eligible for this release.
CREATE TABLE witness.full_state_archive_pins(
 archive_id uuid PRIMARY KEY REFERENCES witness.archive_manifest_pins(archive_id),
 control_state bytea NOT NULL CHECK(octet_length(control_state)=32),
 provider_state bytea NOT NULL CHECK(octet_length(provider_state)=32)
);
CREATE FUNCTION witness.pin_full_state_archive(p_incident uuid,p_archive uuid,p_digest bytea,p_signer_one bytea,p_signer_two bytea,
 p_control bytea,p_provider bytea,p_created timestamptz,
 p_business text,p_business_epoch uuid,p_business_head bigint,p_business_anchor uuid,
 p_admin text,p_admin_epoch uuid,p_admin_head bigint,p_admin_anchor uuid,p_control_state bytea,p_provider_state bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF session_user<>'platform_witness_archive' OR p_control_state IS NULL OR octet_length(p_control_state)<>32
 OR p_provider_state IS NULL OR octet_length(p_provider_state)<>32 THEN RETURN false; END IF;
 IF NOT witness.pin_archive_manifest(p_incident,p_archive,p_digest,p_signer_one,p_signer_two,p_control,p_provider,p_created,
 p_business,p_business_epoch,p_business_head,p_business_anchor,p_admin,p_admin_epoch,p_admin_head,p_admin_anchor)
 THEN RETURN false; END IF;
 INSERT INTO witness.full_state_archive_pins(archive_id,control_state,provider_state) VALUES(p_archive,p_control_state,p_provider_state);
 RETURN true;
END
$fn$;
CREATE FUNCTION witness.matches_full_state_archive(p_incident uuid,p_archive uuid,p_digest bytea,p_signer_one bytea,p_signer_two bytea,
 p_control_state bytea,p_provider_state bytea)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT witness.matches_archive_manifest(p_incident,p_archive,p_digest,p_signer_one,p_signer_two)
 AND EXISTS(SELECT 1 FROM witness.full_state_archive_pins f WHERE f.archive_id=p_archive
 AND f.control_state=p_control_state AND f.provider_state=p_provider_state)
$fn$;
CREATE TABLE witness.exact_restore_reviews(
 release_id uuid PRIMARY KEY CHECK(release_id<>'00000000-0000-0000-0000-000000000000'),
 incident_id uuid NOT NULL REFERENCES witness.restore_fences(incident_id),
 archive_id uuid NOT NULL REFERENCES witness.full_state_archive_pins(archive_id),
 manifest_digest bytea NOT NULL CHECK(octet_length(manifest_digest)=32),
 previous_marker uuid,
 proposed_by name NOT NULL,
 proposed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON TABLE witness.full_state_archive_pins,witness.exact_restore_reviews FROM PUBLIC;

-- Only the single outstanding PLANNED fence with a full-state pin can be
-- reviewed. Unknown history and every unrelated open incident stay fenced.
CREATE FUNCTION witness.exact_restore_reviewable(p_incident uuid,p_archive uuid,p_digest bytea)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT EXISTS(SELECT 1 FROM witness.restore_fences f
 JOIN witness.archive_manifest_pins p ON p.incident_id=f.incident_id
 JOIN witness.full_state_archive_pins a ON a.archive_id=p.archive_id
 WHERE f.incident_id=p_incident AND f.reason='planned_restore' AND p.archive_id=p_archive
 AND p.manifest_digest=p_digest AND NOT EXISTS(SELECT 1 FROM witness.exact_restore_releases r WHERE r.incident_id=f.incident_id))
 AND (SELECT count(*) FROM witness.restore_fences f WHERE NOT EXISTS(
 SELECT 1 FROM witness.exact_restore_releases r WHERE r.incident_id=f.incident_id))=1
 AND (SELECT count(*) FROM witness.streams)=2
 AND (SELECT count(*) FROM witness.archive_manifest_streams a JOIN witness.streams s ON s.issuer=a.issuer
 WHERE a.archive_id=p_archive AND a.epoch=s.epoch AND a.head=s.head AND a.anchor=s.anchor)=2
$fn$;
CREATE FUNCTION witness.propose_exact_restore_release(p_release uuid,p_incident uuid,p_archive uuid,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF session_user<>'platform_witness_restore_reviewer' OR p_release IS NULL OR p_release='00000000-0000-0000-0000-000000000000' THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(99325001);
 IF NOT witness.exact_restore_reviewable(p_incident,p_archive,p_digest) THEN RETURN false; END IF;
 INSERT INTO witness.exact_restore_reviews(release_id,incident_id,archive_id,manifest_digest,previous_marker,proposed_by)
 VALUES(p_release,p_incident,p_archive,p_digest,witness.read_exact_restore_release_marker(),session_user) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END
$fn$;
CREATE FUNCTION witness.exact_restore_approval_ready(p_release uuid,p_incident uuid,p_archive uuid,p_digest bytea)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT witness.exact_restore_reviewable(p_incident,p_archive,p_digest)
 AND EXISTS(SELECT 1 FROM witness.exact_restore_reviews r WHERE r.release_id=p_release AND r.incident_id=p_incident
 AND r.archive_id=p_archive AND r.manifest_digest=p_digest AND r.proposed_by='platform_witness_restore_reviewer'
 AND r.previous_marker IS NOT DISTINCT FROM witness.read_exact_restore_release_marker()
 AND r.proposed_at>clock_timestamp()-interval '30 minutes')
$fn$;
-- The separate trusted release process MUST independently repeat full-state
-- verification and commit control.prepare_exact_restore_release first.
-- If this role invokes SQL out of order, host access still requires the
-- exact durable control marker. Neither role can reset either checkpoint.
CREATE FUNCTION witness.complete_exact_restore_release(p_release uuid,p_incident uuid,p_archive uuid,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF session_user<>'platform_witness_restore_release' THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(99325001);
 IF NOT witness.exact_restore_approval_ready(p_release,p_incident,p_archive,p_digest) THEN RETURN false; END IF;
 INSERT INTO witness.exact_restore_releases(release_id,incident_id,manifest_digest,approved_by)
 VALUES(p_release,p_incident,p_digest,session_user);
 RETURN true;
END
$fn$;


-- Separate control-only continuity: provider events cannot account for
-- local suspensions, targeted revocations, receipts or grant changes.
CREATE TABLE witness.control_revision_state(
 singleton boolean PRIMARY KEY CHECK(singleton),
 epoch uuid NOT NULL,
 head bigint NOT NULL DEFAULT 0 CHECK(head>=0),
 anchor uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 CHECK((head=0)=(anchor='00000000-0000-0000-0000-000000000000'))
);
CREATE TABLE witness.control_revision_entries(
 seq bigint PRIMARY KEY CHECK(seq>0),
 entry_id uuid NOT NULL UNIQUE,
 prior_anchor uuid NOT NULL,
 occurred_at timestamptz NOT NULL,
 retained_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE FUNCTION witness.register_control_revision(p_epoch uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF session_user<>'platform_witness_bootstrap' OR p_epoch IS NULL OR p_epoch='00000000-0000-0000-0000-000000000000' THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(99325001);
 IF EXISTS(SELECT 1 FROM witness.restore_fences) THEN RETURN false; END IF;
 INSERT INTO witness.control_revision_state(singleton,epoch) VALUES(true,p_epoch) ON CONFLICT DO NOTHING;
 RETURN EXISTS(SELECT 1 FROM witness.control_revision_state WHERE singleton AND epoch=p_epoch);
END
$fn$;
CREATE FUNCTION witness.read_control_revision_head()
RETURNS TABLE(epoch uuid,head bigint,anchor uuid,fenced boolean,healthy boolean)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT s.epoch,s.head,s.anchor,witness.active_restore_fence(),
 (SELECT count(*) FROM witness.control_revision_entries)=s.head
 AND (s.head=0 OR EXISTS(SELECT 1 FROM witness.control_revision_entries e WHERE e.seq=s.head AND e.entry_id=s.anchor))
 FROM witness.control_revision_state s WHERE s.singleton
$fn$;
CREATE FUNCTION witness.retain_control_revision(p_epoch uuid,p_seq bigint,p_id uuid,p_prior uuid,p_time timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE s witness.control_revision_state%ROWTYPE;
BEGIN
 IF session_user<>'platform_witness_control_revision_mirror' OR p_epoch IS NULL OR p_seq IS NULL OR p_seq<=0
 OR p_id IS NULL OR p_id='00000000-0000-0000-0000-000000000000' OR p_prior IS NULL
 OR p_time IS NULL OR NOT isfinite(p_time) OR p_time>clock_timestamp() OR p_time<=timestamptz '1970-01-01'
 THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock_shared(99325001);
 SELECT * INTO s FROM witness.control_revision_state WHERE singleton FOR UPDATE;
 IF NOT FOUND OR s.epoch<>p_epoch THEN RETURN false; END IF;
 IF p_seq<=s.head THEN
  RETURN EXISTS(SELECT 1 FROM witness.control_revision_entries e WHERE e.seq=p_seq AND e.entry_id=p_id
   AND e.prior_anchor=p_prior AND e.occurred_at=p_time);
 END IF;
 IF p_seq<>s.head+1 OR s.anchor<>p_prior OR witness.active_restore_fence() THEN RETURN false; END IF;
 INSERT INTO witness.control_revision_entries(seq,entry_id,prior_anchor,occurred_at) VALUES(p_seq,p_id,p_prior,p_time);
 UPDATE witness.control_revision_state SET head=p_seq,anchor=p_id WHERE singleton;
 RETURN true;
END
$fn$;
REVOKE ALL ON TABLE witness.control_revision_state,witness.control_revision_entries FROM PUBLIC;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA witness FROM PUBLIC;
GRANT CONNECT ON DATABASE platform_security_witness TO platform_witness_reader,platform_witness_mirror,platform_witness_bootstrap,platform_witness_incident,platform_witness_archive,platform_witness_restore_reviewer,platform_witness_restore_release;
GRANT USAGE ON SCHEMA witness TO platform_witness_reader,platform_witness_mirror,platform_witness_bootstrap,platform_witness_incident,platform_witness_archive,platform_witness_restore_reviewer,platform_witness_restore_release;
GRANT EXECUTE ON FUNCTION witness.read_head(text),witness.read_anchor(text,bigint) TO platform_witness_reader,platform_witness_mirror,platform_witness_bootstrap,platform_witness_incident;
GRANT EXECUTE ON FUNCTION witness.register_stream(text,uuid) TO platform_witness_bootstrap;
GRANT EXECUTE ON FUNCTION witness.retain_entry(text,uuid,bigint,uuid,uuid,text,text,timestamptz) TO platform_witness_mirror;
GRANT EXECUTE ON FUNCTION witness.open_restore_fence(uuid,text) TO platform_witness_incident;
GRANT EXECUTE ON FUNCTION witness.pin_archive_manifest(uuid,uuid,bytea,bytea,bytea,bytea,bytea,timestamptz,text,uuid,bigint,uuid,text,uuid,bigint,uuid) TO platform_witness_archive;
GRANT EXECUTE ON FUNCTION witness.matches_archive_manifest(uuid,uuid,bytea,bytea,bytea) TO platform_witness_reader,platform_witness_archive;
GRANT EXECUTE ON FUNCTION witness.pin_full_state_archive(uuid,uuid,bytea,bytea,bytea,bytea,bytea,timestamptz,text,uuid,bigint,uuid,text,uuid,bigint,uuid,bytea,bytea) TO platform_witness_archive;
GRANT EXECUTE ON FUNCTION witness.matches_full_state_archive(uuid,uuid,bytea,bytea,bytea,bytea,bytea) TO platform_witness_reader,platform_witness_archive,platform_witness_restore_reviewer,platform_witness_restore_release;
GRANT EXECUTE ON FUNCTION witness.read_exact_restore_release_marker() TO platform_witness_restore_release;
GRANT EXECUTE ON FUNCTION witness.propose_exact_restore_release(uuid,uuid,uuid,bytea) TO platform_witness_restore_reviewer;
GRANT EXECUTE ON FUNCTION witness.exact_restore_approval_ready(uuid,uuid,uuid,bytea),
 witness.complete_exact_restore_release(uuid,uuid,uuid,bytea) TO platform_witness_restore_release;
GRANT CONNECT ON DATABASE platform_security_witness TO platform_witness_control_revision_mirror;
GRANT USAGE ON SCHEMA witness TO platform_witness_control_revision_mirror;
GRANT EXECUTE ON FUNCTION witness.register_control_revision(uuid) TO platform_witness_bootstrap;
GRANT EXECUTE ON FUNCTION witness.read_control_revision_head() TO platform_witness_reader,platform_witness_control_revision_mirror,platform_witness_bootstrap;
GRANT EXECUTE ON FUNCTION witness.retain_control_revision(uuid,bigint,uuid,uuid,timestamptz) TO platform_witness_control_revision_mirror;
COMMIT;
