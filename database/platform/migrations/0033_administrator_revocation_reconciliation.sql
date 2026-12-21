-- Durable provider reconciliation obligations for all local admin revocations.
-- Close only on exact verified logout receipt; no fabricated provider evidence.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=33 AND name='administrator_revocation_reconciliation') AS already_applied \gset
\if :already_applied
\echo 'Migration 0033 already applied.'
\else
CREATE TABLE control.platform_administrator_revocation_reconciliation (
 session_id uuid PRIMARY KEY REFERENCES control.platform_administrator_sessions(id) ON DELETE RESTRICT,
 queued_at timestamptz NOT NULL,
 observed_at timestamptz,
 observation_event_id text,
 CHECK ((observed_at IS NULL)=(observation_event_id IS NULL)),
 CHECK (observed_at IS NULL OR observed_at>=queued_at)
);
REVOKE ALL ON TABLE control.platform_administrator_revocation_reconciliation
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

INSERT INTO control.platform_administrator_revocation_reconciliation(session_id,queued_at)
 SELECT session_id,occurred_at FROM control.platform_administrator_session_audit WHERE event_type='revoked';

-- Historical exact receipts are valid positive observations. Preserve the
-- original queued timestamp and never manufacture a historical observation time.
WITH evidence AS (
 SELECT DISTINCT ON (q.session_id) q.session_id,r.event_id
 FROM control.platform_administrator_revocation_reconciliation q
 JOIN control.platform_administrator_sessions s ON s.id=q.session_id
 JOIN control.platform_administrator_grants g ON g.id=s.grant_id
 JOIN control.platform_administrator_logout_receipts r ON r.issuer=g.issuer AND r.subject=g.subject AND r.provider_session_id=s.provider_session_id
 WHERE s.revoked_at IS NOT NULL ORDER BY q.session_id,r.received_at,r.event_id
)
UPDATE control.platform_administrator_revocation_reconciliation q
 SET observed_at=greatest(clock_timestamp(),q.queued_at),observation_event_id=e.event_id
 FROM evidence e WHERE e.session_id=q.session_id;

CREATE FUNCTION control.queue_administrator_revocation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NEW.event_type='revoked' THEN
  INSERT INTO control.platform_administrator_revocation_reconciliation(session_id,queued_at)
  VALUES(NEW.session_id,NEW.occurred_at) ON CONFLICT(session_id) DO NOTHING;
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER administrator_revocation_reconciliation_after_audit
 AFTER INSERT ON control.platform_administrator_session_audit
 FOR EACH ROW EXECUTE FUNCTION control.queue_administrator_revocation();

-- Signed callback inserts receipt, obtains the established sid/grant locks,
-- revokes if needed, queues via the audit trigger, then closes the exact
-- obligation before commit. No additional cross-transaction lock order.
CREATE OR REPLACE FUNCTION control.apply_platform_administrator_logout(p_issuer text,p_subject text,p_sid text,p_jti text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_inserted integer; v_subject text; v_sid text; v_grant uuid;
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_jti IS NULL
 OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR p_issuer !~ '/realms/platform-admin$'
 OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject)=''
 OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)=''
 OR char_length(p_jti) NOT BETWEEN 1 AND 512 OR btrim(p_jti)='' THEN RETURN false; END IF;
 INSERT INTO control.platform_administrator_logout_receipts(issuer,event_id,subject,provider_session_id)
 VALUES(p_issuer,p_jti,p_subject,p_sid) ON CONFLICT DO NOTHING;
 GET DIAGNOSTICS v_inserted=ROW_COUNT;
 IF v_inserted=0 THEN
  SELECT subject,provider_session_id INTO v_subject,v_sid FROM control.platform_administrator_logout_receipts
  WHERE issuer=p_issuer AND event_id=p_jti;
  RETURN FOUND AND v_subject COLLATE "C"=p_subject COLLATE "C" AND v_sid COLLATE "C"=p_sid COLLATE "C";
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52431));
 INSERT INTO control.platform_administrator_logout_barriers(issuer,subject,provider_session_id)
 VALUES(p_issuer,p_subject,p_sid) ON CONFLICT DO NOTHING;
 SELECT id INTO v_grant FROM control.platform_administrator_grants WHERE issuer=p_issuer AND subject=p_subject FOR UPDATE;
 IF FOUND THEN
  WITH denied AS (
   UPDATE control.platform_administrator_sessions SET revoked_at=greatest(clock_timestamp(),issued_at)
   WHERE grant_id=v_grant AND provider_session_id=p_sid AND revoked_at IS NULL RETURNING id,revoked_at
  )
  INSERT INTO control.platform_administrator_session_audit(session_id,event_type,occurred_at)
   SELECT id,'revoked',revoked_at FROM denied;
 END IF;
 UPDATE control.platform_administrator_revocation_reconciliation q
 SET observed_at=greatest(clock_timestamp(),q.queued_at),observation_event_id=p_jti
 FROM control.platform_administrator_sessions s
 WHERE q.session_id=s.id AND s.grant_id=v_grant AND s.provider_session_id=p_sid
 AND s.revoked_at IS NOT NULL AND q.observed_at IS NULL;
 RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION control.apply_platform_administrator_logout(text,text,text,text)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.resolve_pending_administrator_revocation(p_session uuid)
RETURNS TABLE(issuer text,subject text,provider_session_id text)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT g.issuer,g.subject,s.provider_session_id
 FROM control.platform_administrator_revocation_reconciliation q
 JOIN control.platform_administrator_sessions s ON s.id=q.session_id
 JOIN control.platform_administrator_grants g ON g.id=s.grant_id
 WHERE q.session_id=p_session AND q.observed_at IS NULL AND s.revoked_at IS NOT NULL
$fn$;
REVOKE ALL ON FUNCTION control.queue_administrator_revocation(),control.resolve_pending_administrator_revocation(uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(33,'administrator_revocation_reconciliation');
\endif
COMMIT;
