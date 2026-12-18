-- Record verified provider logout even when no internal session has been issued.
-- Keep tombstones until a separately approved retention policy can prove safe deletion.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=6 AND name='session_logout_barrier') AS already_applied \gset
\if :already_applied
\echo 'Migration 0006 already applied.'
\else
CREATE TABLE control.provider_session_logout_barriers (
    issuer text COLLATE "C" NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 512 AND btrim(issuer)<>''),
    subject text COLLATE "C" NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 512 AND btrim(subject)<>''),
    provider_session_id text COLLATE "C" NOT NULL CHECK (char_length(provider_session_id) BETWEEN 1 AND 512 AND btrim(provider_session_id)<>''),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (issuer,subject,provider_session_id)
);
-- Same lock key as migration 0005. Preserve underlying issue/revoke behavior
-- behind wrappers; do not grant direct access to the original functions.
ALTER FUNCTION control.issue_customer_session(text,text,text,uuid) RENAME TO issue_customer_session_core;
ALTER FUNCTION control.revoke_customer_session(text,text,text) RENAME TO revoke_customer_session_core;
REVOKE ALL ON FUNCTION control.issue_customer_session_core(text,text,text,uuid) FROM platform_session_writer,PUBLIC;
REVOKE ALL ON FUNCTION control.revoke_customer_session_core(text,text,text) FROM platform_session_writer,PUBLIC;

CREATE FUNCTION control.issue_customer_session(p_issuer text,p_subject text,p_sid text,p_org uuid)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_org IS NULL
    OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR btrim(p_issuer)=''
    OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject)=''
    OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)='' THEN
    RETURN NULL;
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52401));
 IF EXISTS (SELECT 1 FROM control.provider_session_logout_barriers
            WHERE issuer=p_issuer AND subject=p_subject AND provider_session_id=p_sid) THEN
    RETURN NULL;
 END IF;
 RETURN control.issue_customer_session_core(p_issuer,p_subject,p_sid,p_org);
END
$fn$;

-- Ordinary internal revocation retains its original return contract.
CREATE FUNCTION control.revoke_customer_session(p_issuer text,p_subject text,p_sid text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 RETURN control.revoke_customer_session_core(p_issuer,p_subject,p_sid);
END
$fn$;

-- Only trusted server code that verifies a provider logout event may invoke this.
-- No event verification or API endpoint is introduced by this migration.
CREATE FUNCTION control.record_provider_logout(p_issuer text,p_subject text,p_sid text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL
    OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR btrim(p_issuer)=''
    OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject)=''
    OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)='' THEN
    RETURN false;
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52401));
 INSERT INTO control.provider_session_logout_barriers(issuer,subject,provider_session_id)
 VALUES (p_issuer,p_subject,p_sid) ON CONFLICT DO NOTHING;
 PERFORM control.revoke_customer_session_core(p_issuer,p_subject,p_sid);
 RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION control.issue_customer_session(text,text,text,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION control.revoke_customer_session(text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION control.record_provider_logout(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.issue_customer_session(text,text,text,uuid) TO platform_session_writer;
GRANT EXECUTE ON FUNCTION control.revoke_customer_session(text,text,text) TO platform_session_writer;
GRANT EXECUTE ON FUNCTION control.record_provider_logout(text,text,text) TO platform_session_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (6,'session_logout_barrier');
\endif
COMMIT;
