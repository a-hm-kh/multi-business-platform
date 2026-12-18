-- Durable replay receipt and atomic per-session revocation.
-- Only verified provider events may reach this capability; no token storage.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=9 AND name='provider_logout_receipts') AS already_applied \gset
\if :already_applied
\echo 'Migration 0009 already applied.'
\else
CREATE TABLE control.provider_logout_receipts (
    issuer text COLLATE "C" NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 512 AND btrim(issuer)<>''),
    event_id text COLLATE "C" NOT NULL CHECK (char_length(event_id) BETWEEN 1 AND 512 AND btrim(event_id)<>''),
    subject text COLLATE "C" NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 512 AND btrim(subject)<>''),
    provider_session_id text COLLATE "C" NOT NULL CHECK (char_length(provider_session_id) BETWEEN 1 AND 512 AND btrim(provider_session_id)<>''),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (issuer,event_id)
);

CREATE FUNCTION control.apply_provider_logout_event(p_issuer text,p_subject text,p_sid text,p_jti text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE
 v_inserted integer;
 v_subject text;
 v_sid text;
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_jti IS NULL
    OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR btrim(p_issuer)=''
    OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject)=''
    OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)=''
    OR char_length(p_jti) NOT BETWEEN 1 AND 512 OR btrim(p_jti)='' THEN
    RETURN false;
 END IF;
 -- A receipt and its effects commit together. Concurrent duplicate inserts
 -- serialize on this unique key; READ COMMITTED is required by callers.
 INSERT INTO control.provider_logout_receipts(issuer,event_id,subject,provider_session_id)
 VALUES(p_issuer,p_jti,p_subject,p_sid) ON CONFLICT DO NOTHING;
 GET DIAGNOSTICS v_inserted = ROW_COUNT;
 IF v_inserted=0 THEN
    SELECT subject,provider_session_id INTO v_subject,v_sid
    FROM control.provider_logout_receipts WHERE issuer=p_issuer AND event_id=p_jti;
    RETURN FOUND AND v_subject COLLATE "C"=p_subject COLLATE "C" AND v_sid COLLATE "C"=p_sid COLLATE "C";
 END IF;
 IF NOT control.record_provider_logout(p_issuer,p_subject,p_sid) THEN
    RAISE EXCEPTION 'Verified logout receipt could not be applied';
 END IF;
 RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION control.apply_provider_logout_event(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.apply_provider_logout_event(text,text,text,text) TO platform_session_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (9,'provider_logout_receipts');
\endif
COMMIT;
