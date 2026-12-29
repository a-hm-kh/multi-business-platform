-- Independently retained provider journal mirror. No raw event payloads.
-- No auto-trust of an empty scan, reset epoch, rewind, or unexpected fork.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=56 AND name='provider_security_journal') AS already_applied \gset
\if :already_applied
\echo 'Migration 0056 already applied.'
\else
CREATE TABLE control.provider_journal_checkpoints (
 issuer text COLLATE "C" PRIMARY KEY CHECK(issuer ~ '/realms/(business|platform-admin)$'),
 epoch uuid NOT NULL,
 head bigint NOT NULL DEFAULT 0 CHECK(head>=0),
 anchor uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
 observed_at timestamptz,
 registered_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE control.provider_journal_entries (
 issuer text COLLATE "C" NOT NULL REFERENCES control.provider_journal_checkpoints(issuer),
 seq bigint NOT NULL CHECK(seq>0),
 entry_id uuid NOT NULL UNIQUE,
 prior_anchor uuid NOT NULL,
 subject text COLLATE "C",
 kind text NOT NULL CHECK(kind IN ('password_changed','recovery_contact_changed','provider_account_changed','policy_changed')),
 occurred_at timestamptz NOT NULL,
 received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(issuer,seq),
 CHECK((kind='policy_changed' AND subject IS NULL) OR (kind<>'policy_changed' AND subject IS NOT NULL))
);
REVOKE ALL ON TABLE control.provider_journal_checkpoints,control.provider_journal_entries
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Only a controlled bootstrap or journaled policy change can be reviewed
-- for release by the exact-current-history procedure. Any actual uncertainty
-- disqualifies that route and requires independent reconstruction.
CREATE TABLE control.provider_journal_reviewable_incidents (
 evidence_id uuid PRIMARY KEY REFERENCES control.provider_event_gap_quarantines(evidence_id) ON DELETE CASCADE,
 issuer text COLLATE "C" NOT NULL UNIQUE,
 reason text NOT NULL CHECK(reason IN ('bootstrap','journaled_policy')),
 disqualified_at timestamptz
);
REVOKE ALL ON TABLE control.provider_journal_reviewable_incidents FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.record_journal_continuity_fault(p_issuer text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended(p_issuer,52446));
 IF NOT control.ensure_provider_event_gap(p_issuer,'unverifiable_history') THEN RETURN false; END IF;
 UPDATE control.provider_journal_reviewable_incidents SET disqualified_at=clock_timestamp()
 WHERE issuer=p_issuer AND disqualified_at IS NULL;
 UPDATE control.provider_journal_checkpoints SET observed_at=NULL WHERE issuer=p_issuer;
 RETURN true;
END
$fn$;

-- Bootstrap is explicit and independently scoped. It can only register a
-- new empty checkpoint, never overwrite a restored or existing history.
CREATE FUNCTION control.register_provider_journal(p_issuer text,p_epoch uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_issuer IS NULL OR p_issuer !~ '/realms/(business|platform-admin)$' OR char_length(p_issuer)>512
 OR p_epoch IS NULL OR p_epoch='00000000-0000-0000-0000-000000000000' THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_issuer,52446));
 INSERT INTO control.provider_journal_checkpoints(issuer,epoch) VALUES(p_issuer,p_epoch) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false; END IF;
 -- No pre-journal session may survive the bootstrap boundary.
 IF NOT EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines WHERE issuer=p_issuer) THEN
  IF NOT control.ensure_provider_event_gap(p_issuer,'unverifiable_history') THEN RAISE EXCEPTION 'Cannot quarantine bootstrap'; END IF;
  INSERT INTO control.provider_journal_reviewable_incidents(evidence_id,issuer,reason)
  SELECT evidence_id,issuer,'bootstrap' FROM control.provider_event_gap_quarantines WHERE issuer=p_issuer;
 END IF;
 RETURN true;
END
$fn$;
CREATE FUNCTION control.read_provider_journal_checkpoint(p_issuer text)
RETURNS TABLE(epoch uuid,head bigint,anchor uuid,observed_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT c.epoch,c.head,c.anchor,c.observed_at FROM control.provider_journal_checkpoints c WHERE c.issuer=p_issuer
$fn$;

CREATE FUNCTION control.mirror_provider_journal_entry(p_issuer text,p_epoch uuid,p_seq bigint,p_id uuid,p_prior uuid,p_subject text,p_kind text,p_time timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE c control.provider_journal_checkpoints%ROWTYPE; v_email text; v_linked boolean; v_source text;
BEGIN
 IF p_issuer IS NULL OR p_issuer !~ '/realms/(business|platform-admin) OR p_id IS NULL OR p_id='00000000-0000-0000-0000-000000000000'
 OR p_prior IS NULL OR p_kind IS NULL OR p_kind NOT IN ('password_changed','recovery_contact_changed','provider_account_changed','policy_changed')
 OR p_time IS NULL OR NOT isfinite(p_time) OR p_time>clock_timestamp() OR p_time<=timestamptz '1970-01-01'
 OR (p_kind='policy_changed' AND p_subject IS NOT NULL)
 OR (p_kind<>'policy_changed' AND (p_subject IS NULL OR p_subject !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'))
 THEN RETURN false; END IF;
 -- Mirror and denial serialized with issuer release and issuance.
 PERFORM pg_advisory_xact_lock(hashtextextended(p_issuer,52446));
 SELECT * INTO c FROM control.provider_journal_checkpoints WHERE issuer=p_issuer FOR UPDATE;
 IF NOT FOUND OR c.epoch<>p_epoch THEN RETURN false; END IF;
 IF p_seq<=c.head THEN
  RETURN EXISTS(SELECT 1 FROM control.provider_journal_entries e WHERE e.issuer=p_issuer AND e.seq=p_seq
   AND e.entry_id=p_id AND e.prior_anchor=p_prior AND e.subject IS NOT DISTINCT FROM p_subject
   AND e.kind=p_kind AND e.occurred_at=p_time);
 END IF;
 IF p_seq<>c.head+1 OR c.anchor<>p_prior THEN RETURN false; END IF;
 IF p_kind='policy_changed' THEN
  IF NOT EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines WHERE issuer=p_issuer) THEN
   IF NOT control.ensure_provider_event_gap(p_issuer,'unverifiable_history') THEN RETURN false; END IF;
   INSERT INTO control.provider_journal_reviewable_incidents(evidence_id,issuer,reason)
   SELECT evidence_id,issuer,'journaled_policy' FROM control.provider_event_gap_quarantines WHERE issuer=p_issuer;
  END IF;
 ELSE
  -- Inactive enrolled subjects and service accounts are still retained in
  -- the journal. Only linked local identities get local notices/cutoffs.
  -- No unknown subject can acquire a local identity through this function.
  IF p_issuer ~ '/realms/business$' THEN
   PERFORM 1 FROM control.external_identities e JOIN control.identity_accounts a ON a.id=e.account_id
   WHERE e.issuer=p_issuer AND e.subject=p_subject FOR UPDATE OF a;
  ELSE
   PERFORM 1 FROM control.platform_administrator_grants g WHERE g.issuer=p_issuer AND g.subject=p_subject FOR UPDATE;
  END IF;
  v_linked:=FOUND;
  IF v_linked THEN
   SELECT email INTO v_email FROM control.identity_security_contacts WHERE issuer=p_issuer AND subject=p_subject;
   PERFORM control.invalidate_security_subject(p_issuer,p_subject);
   v_source:='provider-journal:'||p_id::text;
   IF NOT control.append_security_notice(p_issuer,p_subject,v_source,p_kind,v_email) THEN
    RAISE EXCEPTION 'Journal notice conflict'; END IF;
  END IF;
 END IF;
 INSERT INTO control.provider_journal_entries(issuer,seq,entry_id,prior_anchor,subject,kind,occurred_at)
 VALUES(p_issuer,p_seq,p_id,p_prior,p_subject,p_kind,p_time);
 UPDATE control.provider_journal_checkpoints SET head=p_seq,anchor=p_id,observed_at=NULL WHERE issuer=p_issuer;
 RETURN true;
END
$fn$;
-- A checkpoint is fresh only after a healthy consistent provider snapshot
-- has been read all the way to its exact head. No gap is cleared here.
CREATE FUNCTION control.observe_provider_journal_head(p_issuer text,p_epoch uuid,p_head bigint,p_anchor uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 UPDATE control.provider_journal_checkpoints SET observed_at=clock_timestamp()
 WHERE issuer=p_issuer AND epoch=p_epoch AND head=p_head AND anchor=p_anchor;
 RETURN FOUND;
END
$fn$;
CREATE FUNCTION control.provider_journal_access_ready(p_issuer text,p_epoch uuid,p_head bigint,p_anchor uuid)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT EXISTS(SELECT 1 FROM control.provider_journal_checkpoints c WHERE c.issuer=p_issuer AND c.epoch=p_epoch
 AND c.head=p_head AND c.anchor=p_anchor AND c.observed_at>clock_timestamp()-interval '30 seconds'
 AND NOT EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=p_issuer))
$fn$;
REVOKE ALL ON FUNCTION control.record_journal_continuity_fault(text),control.register_provider_journal(text,uuid),
 control.read_provider_journal_checkpoint(text),
 control.mirror_provider_journal_entry(text,uuid,bigint,uuid,uuid,text,text,timestamptz),
 control.observe_provider_journal_head(text,uuid,bigint,uuid),
 control.provider_journal_access_ready(text,uuid,bigint,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(56,'provider_security_journal');
\endif
COMMIT;

 OR p_epoch IS NULL OR p_epoch='00000000-0000-0000-0000-000000000000'
 OR p_seq IS NULL OR p_seq<=0 OR p_id IS NULL OR p_id='00000000-0000-0000-0000-000000000000'
 OR p_prior IS NULL OR p_kind IS NULL OR p_kind NOT IN ('password_changed','recovery_contact_changed','provider_account_changed','policy_changed')
 OR p_time IS NULL OR NOT isfinite(p_time) OR p_time>clock_timestamp() OR p_time<=timestamptz '1970-01-01'
 OR (p_kind='policy_changed' AND p_subject IS NOT NULL)
 OR (p_kind<>'policy_changed' AND (p_subject IS NULL OR p_subject !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'))
 THEN RETURN false; END IF;
 -- Mirror and denial serialized with issuer release and issuance.
 PERFORM pg_advisory_xact_lock(hashtextextended(p_issuer,52446));
 SELECT * INTO c FROM control.provider_journal_checkpoints WHERE issuer=p_issuer FOR UPDATE;
 IF NOT FOUND OR c.epoch<>p_epoch THEN RETURN false; END IF;
 IF p_seq<=c.head THEN
  RETURN EXISTS(SELECT 1 FROM control.provider_journal_entries e WHERE e.issuer=p_issuer AND e.seq=p_seq
   AND e.entry_id=p_id AND e.prior_anchor=p_prior AND e.subject IS NOT DISTINCT FROM p_subject
   AND e.kind=p_kind AND e.occurred_at=p_time);
 END IF;
 IF p_seq<>c.head+1 OR c.anchor<>p_prior THEN RETURN false; END IF;
 IF p_kind='policy_changed' THEN
  IF NOT EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines WHERE issuer=p_issuer) THEN
   IF NOT control.ensure_provider_event_gap(p_issuer,'unverifiable_history') THEN RETURN false; END IF;
   INSERT INTO control.provider_journal_reviewable_incidents(evidence_id,issuer,reason)
   SELECT evidence_id,issuer,'journaled_policy' FROM control.provider_event_gap_quarantines WHERE issuer=p_issuer;
  END IF;
 ELSE
  -- Inactive enrolled subjects and service accounts are still retained in
  -- the journal. Only linked local identities get local notices/cutoffs.
  -- No unknown subject can acquire a local identity through this function.
  IF p_issuer ~ '/realms/business$' THEN
   PERFORM 1 FROM control.external_identities e JOIN control.identity_accounts a ON a.id=e.account_id
   WHERE e.issuer=p_issuer AND e.subject=p_subject FOR UPDATE OF a;
  ELSE
   PERFORM 1 FROM control.platform_administrator_grants g WHERE g.issuer=p_issuer AND g.subject=p_subject FOR UPDATE;
  END IF;
  v_linked:=FOUND;
  IF v_linked THEN
   SELECT email INTO v_email FROM control.identity_security_contacts WHERE issuer=p_issuer AND subject=p_subject;
   PERFORM control.invalidate_security_subject(p_issuer,p_subject);
   v_source:='provider-journal:'||p_id::text;
   IF NOT control.append_security_notice(p_issuer,p_subject,v_source,p_kind,v_email) THEN
    RAISE EXCEPTION 'Journal notice conflict'; END IF;
  END IF;
 END IF;
 INSERT INTO control.provider_journal_entries(issuer,seq,entry_id,prior_anchor,subject,kind,occurred_at)
 VALUES(p_issuer,p_seq,p_id,p_prior,p_subject,p_kind,p_time);
 UPDATE control.provider_journal_checkpoints SET head=p_seq,anchor=p_id,observed_at=NULL WHERE issuer=p_issuer;
 RETURN true;
END
$fn$;
-- A checkpoint is fresh only after a healthy consistent provider snapshot
-- has been read all the way to its exact head. No gap is cleared here.
CREATE FUNCTION control.observe_provider_journal_head(p_issuer text,p_epoch uuid,p_head bigint,p_anchor uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 UPDATE control.provider_journal_checkpoints SET observed_at=clock_timestamp()
 WHERE issuer=p_issuer AND epoch=p_epoch AND head=p_head AND anchor=p_anchor;
 RETURN FOUND;
END
$fn$;
CREATE FUNCTION control.provider_journal_access_ready(p_issuer text,p_epoch uuid,p_head bigint,p_anchor uuid)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT EXISTS(SELECT 1 FROM control.provider_journal_checkpoints c WHERE c.issuer=p_issuer AND c.epoch=p_epoch
 AND c.head=p_head AND c.anchor=p_anchor AND c.observed_at>clock_timestamp()-interval '30 seconds'
 AND NOT EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=p_issuer))
$fn$;
REVOKE ALL ON FUNCTION control.record_journal_continuity_fault(text),control.register_provider_journal(text,uuid),
 control.read_provider_journal_checkpoint(text),
 control.mirror_provider_journal_entry(text,uuid,bigint,uuid,uuid,text,text,timestamptz),
 control.observe_provider_journal_head(text,uuid,bigint,uuid),
 control.provider_journal_access_ready(text,uuid,bigint,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(56,'provider_security_journal');
\endif
COMMIT;
