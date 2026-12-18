-- DEC-026: no mandatory lifetime for new operational customer sessions.
-- Existing finite sessions retain their deadline; never silently revive them.
-- Development capability only; no application writer or privileged session access.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=8 AND name='continuous_customer_sessions') AS already_applied \gset
\if :already_applied
\echo 'Migration 0008 already applied.'
\else
ALTER TABLE control.customer_sessions DROP CONSTRAINT ck_customer_session_maximum;
ALTER TABLE control.customer_sessions ALTER COLUMN expires_at DROP NOT NULL;
CREATE OR REPLACE FUNCTION control.issue_customer_session_core(p_issuer text,p_subject text,p_sid text,p_org uuid)
RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
AS $function$
DECLARE
    v_account uuid;
    v_session uuid;
    v_org uuid;
    v_issued timestamptz;
    v_expiry timestamptz;
    v_revoked timestamptz;
    v_now timestamptz;
BEGIN
    IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_org IS NULL
       OR p_org = '00000000-0000-0000-0000-000000000000'
       OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR btrim(p_issuer) = ''
       OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject) = ''
       OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid) = '' THEN
        RETURN NULL;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text, 52401));
    SELECT a.id INTO v_account
    FROM control.external_identities e
    JOIN control.identity_accounts a ON a.id=e.account_id
    JOIN control.organization_memberships m ON m.account_id=a.id AND m.organization_id=p_org
    JOIN control.organizations o ON o.id=m.organization_id
    WHERE e.issuer=p_issuer AND e.subject=p_subject AND e.is_active AND a.is_active
          AND m.is_active AND o.status='active'
    FOR SHARE OF e,a,m,o;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT s.id,s.organization_id,s.issued_at,s.expires_at,s.revoked_at
    INTO v_session,v_org,v_issued,v_expiry,v_revoked
    FROM control.customer_session_bindings b
    JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=b.account_id
    WHERE b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid
    FOR UPDATE OF s;
    v_now := clock_timestamp();
    IF FOUND THEN
        IF v_org=p_org AND v_revoked IS NULL AND v_issued<=v_now AND (v_expiry IS NULL OR v_expiry>v_now) THEN
            RETURN v_session;
        END IF;
        -- Never rebind or revive the same provider session.
        RETURN NULL;
    END IF;
    v_session := gen_random_uuid();
    INSERT INTO control.customer_sessions(id,account_id,organization_id,issued_at,expires_at)
    VALUES (v_session,v_account,p_org,v_now,NULL);
    INSERT INTO control.customer_session_bindings(issuer,subject,provider_session_id,account_id,session_id)
    VALUES (p_issuer,p_subject,p_sid,v_account,v_session);
    INSERT INTO control.session_lifecycle_audit(session_id,event_type,occurred_at)
    VALUES (v_session,'issued',v_now);
    RETURN v_session;
END
$function$;

REVOKE ALL ON FUNCTION control.issue_customer_session_core(text,text,text,uuid) FROM PUBLIC,platform_session_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (8,'continuous_customer_sessions');
\endif
COMMIT;
