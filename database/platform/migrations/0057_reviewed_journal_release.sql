-- Narrow supervised release: only known bootstrap / fully mirrored policy
-- changes. Lost or unverifiable history is not eligible. Distinct trusted
-- maintenance credentials and independently retained review evidence required.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=57 AND name='reviewed_journal_release') AS already_applied \gset
\if :already_applied
\echo 'Migration 0057 already applied.'
\else
CREATE OR REPLACE FUNCTION control.quarantine_provider_event_gap(p_issuer text,p_evidence uuid,p_reason text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE old_row control.provider_event_gap_quarantines%ROWTYPE; v_subject text;
BEGIN
 IF p_issuer IS NULL OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR p_issuer !~ '/realms/(business|platform-admin)$'
 OR p_evidence IS NULL OR p_evidence='00000000-0000-0000-0000-000000000000'
 OR p_reason IS NULL OR p_reason NOT IN ('overflow','history_lost','unverifiable_history','restore_gap') THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_issuer,52446));
 SELECT * INTO old_row FROM control.provider_event_gap_quarantines WHERE issuer=p_issuer;
 IF FOUND THEN
  UPDATE control.provider_journal_reviewable_incidents SET disqualified_at=clock_timestamp()
  WHERE issuer=p_issuer AND disqualified_at IS NULL;
  RETURN old_row.evidence_id=p_evidence AND old_row.reason=p_reason;
 END IF;
 INSERT INTO control.provider_event_gap_quarantines(issuer,evidence_id,reason)
 VALUES(p_issuer,p_evidence,p_reason) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false; END IF;
 IF p_issuer ~ '/realms/business$' THEN
  FOR v_subject IN SELECT e.subject FROM control.external_identities e WHERE e.issuer=p_issuer ORDER BY e.subject LOOP
   PERFORM control.invalidate_security_subject(p_issuer,v_subject);
  END LOOP;
 ELSE
  FOR v_subject IN SELECT g.subject FROM control.platform_administrator_grants g WHERE g.issuer=p_issuer ORDER BY g.subject LOOP
   PERFORM control.invalidate_security_subject(p_issuer,v_subject);
  END LOOP;
 END IF;
 RETURN true;
END
$fn$;

CREATE OR REPLACE FUNCTION control.ensure_provider_event_gap(p_issuer text,p_reason text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_issuer IS NULL OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR p_issuer !~ '/realms/(business|platform-admin)$'
 OR p_reason IS NULL OR p_reason NOT IN ('overflow','unverifiable_history') THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_issuer,52446));
 IF EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines WHERE issuer=p_issuer) THEN
  UPDATE control.provider_journal_reviewable_incidents SET disqualified_at=clock_timestamp()
  WHERE issuer=p_issuer AND disqualified_at IS NULL;
  RETURN true;
 END IF;
 RETURN control.quarantine_provider_event_gap(p_issuer,gen_random_uuid(),p_reason);
END
$fn$;

CREATE TABLE control.provider_journal_release_reviews (
 review_id uuid PRIMARY KEY CHECK(review_id<>'00000000-0000-0000-0000-000000000000'),
 incident_id uuid NOT NULL,
 issuer text COLLATE "C" NOT NULL,
 epoch uuid NOT NULL,
 head bigint NOT NULL CHECK(head>=0),
 anchor uuid NOT NULL,
 review_digest bytea NOT NULL CHECK(octet_length(review_digest)=32),
 proposed_by name NOT NULL,
 proposed_at timestamptz NOT NULL,
 approved_by name,
 approval_digest bytea CHECK(approval_digest IS NULL OR octet_length(approval_digest)=32),
 released_at timestamptz,
 CHECK((approved_by IS NULL AND approval_digest IS NULL AND released_at IS NULL)
 OR (approved_by IS NOT NULL AND approval_digest IS NOT NULL AND released_at IS NOT NULL
 AND approved_by<>proposed_by AND approval_digest<>review_digest AND released_at>=proposed_at))
);
REVOKE ALL ON TABLE control.provider_journal_release_reviews FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.propose_provider_journal_release(p_review uuid,p_incident uuid,p_issuer text,p_epoch uuid,p_head bigint,p_anchor uuid,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF session_user<>'platform_journal_review_runtime' OR p_review IS NULL OR p_review='00000000-0000-0000-0000-000000000000'
 OR p_digest IS NULL OR octet_length(p_digest)<>32 THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_issuer,52446));
 IF NOT EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q
 JOIN control.provider_journal_reviewable_incidents i ON i.evidence_id=q.evidence_id AND i.issuer=q.issuer
 JOIN control.provider_journal_checkpoints c ON c.issuer=q.issuer
 WHERE q.issuer=p_issuer AND q.evidence_id=p_incident AND i.disqualified_at IS NULL
 AND c.epoch=p_epoch AND c.head=p_head AND c.anchor=p_anchor AND c.observed_at>clock_timestamp()-interval '30 seconds')
 THEN RETURN false; END IF;
 INSERT INTO control.provider_journal_release_reviews(review_id,incident_id,issuer,epoch,head,anchor,review_digest,proposed_by,proposed_at)
 VALUES(p_review,p_incident,p_issuer,p_epoch,p_head,p_anchor,p_digest,session_user,clock_timestamp()) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END
$fn$;

CREATE FUNCTION control.release_reviewed_provider_journal(p_review uuid,p_issuer text,p_epoch uuid,p_head bigint,p_anchor uuid,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE r control.provider_journal_release_reviews%ROWTYPE; v_subject text; v_owner record;
BEGIN
 IF session_user<>'platform_journal_release_runtime' OR p_digest IS NULL OR octet_length(p_digest)<>32 THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_issuer,52446));
 SELECT * INTO r FROM control.provider_journal_release_reviews WHERE review_id=p_review AND issuer=p_issuer
 AND epoch=p_epoch AND head=p_head AND anchor=p_anchor AND released_at IS NULL FOR UPDATE;
 IF NOT FOUND OR r.proposed_by=session_user OR r.review_digest=p_digest OR r.proposed_at<=clock_timestamp()-interval '15 minutes'
 THEN RETURN false; END IF;
 PERFORM 1 FROM control.provider_event_gap_quarantines q
 JOIN control.provider_journal_reviewable_incidents i ON i.evidence_id=q.evidence_id AND i.issuer=q.issuer
 JOIN control.provider_journal_checkpoints c ON c.issuer=q.issuer
 WHERE q.issuer=p_issuer AND q.evidence_id=r.incident_id AND i.disqualified_at IS NULL
 AND c.epoch=p_epoch AND c.head=p_head AND c.anchor=p_anchor AND c.observed_at>clock_timestamp()-interval '30 seconds'
 FOR UPDATE OF q,i,c;
 IF NOT FOUND THEN RETURN false; END IF;
 -- Never revive pre-incident or incident-time authentications. Keep all
 -- historical revocation records and pending recovery denial.
 IF p_issuer ~ '/realms/business$' THEN
  FOR v_owner IN SELECT a.organization_id,o.account_id,o.subject,o.designation_at
    FROM control.owner_provider_mfa_observations o JOIN control.identity_accounts a ON a.id=o.account_id
    WHERE o.issuer=p_issuer ORDER BY o.account_id
  LOOP
   IF NOT control.invalidate_owner_provider_mfa_observation(v_owner.organization_id,v_owner.account_id,
    p_issuer,v_owner.subject,v_owner.designation_at,'policy_drift_or_unavailable')
   THEN RAISE EXCEPTION 'Owner policy invalidation failed'; END IF;
  END LOOP;
  FOR v_subject IN SELECT e.subject FROM control.external_identities e WHERE e.issuer=p_issuer ORDER BY e.subject LOOP
   PERFORM control.invalidate_security_subject(p_issuer,v_subject);
  END LOOP;
 ELSIF p_issuer ~ '/realms/platform-admin$' THEN
  FOR v_subject IN SELECT g.subject FROM control.platform_administrator_grants g WHERE g.issuer=p_issuer ORDER BY g.subject LOOP
   PERFORM control.invalidate_security_subject(p_issuer,v_subject);
  END LOOP;
 ELSE RETURN false;
 END IF;
 UPDATE control.provider_journal_release_reviews SET approved_by=session_user,approval_digest=p_digest,released_at=clock_timestamp()
 WHERE review_id=p_review;
 DELETE FROM control.provider_event_gap_quarantines WHERE issuer=p_issuer AND evidence_id=r.incident_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'Incident release conflict'; END IF;
 RETURN true;
END
$fn$;

-- No direct read of personal identities. Reviewer can inspect the precise
-- incident and the immutable journal tuple; external signed review files
-- are retained separately, and the two digests are recorded in the ledger.
CREATE FUNCTION control.read_journal_review_state(p_issuer text)
RETURNS TABLE(incident_id uuid,reason text,reviewable boolean,epoch uuid,head bigint,anchor uuid,observed_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT q.evidence_id,q.reason,i.evidence_id IS NOT NULL AND i.disqualified_at IS NULL,
 c.epoch,c.head,c.anchor,c.observed_at FROM control.provider_event_gap_quarantines q
 LEFT JOIN control.provider_journal_reviewable_incidents i ON i.evidence_id=q.evidence_id
 JOIN control.provider_journal_checkpoints c ON c.issuer=q.issuer WHERE q.issuer=p_issuer
$fn$;
REVOKE ALL ON FUNCTION control.propose_provider_journal_release(uuid,uuid,text,uuid,bigint,uuid,bytea),
 control.release_reviewed_provider_journal(uuid,text,uuid,bigint,uuid,bytea),
 control.read_journal_review_state(text)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(57,'reviewed_journal_release');
\endif
COMMIT;
