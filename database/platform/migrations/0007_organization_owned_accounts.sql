-- DEC-020/022: forward migration, reject ambiguous legacy assignments rather than guessing.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=7 AND name='organization_owned_accounts') AS already_applied \gset
\if :already_applied
\echo 'Migration 0007 already applied.'
\else
ALTER TABLE control.organization_memberships ADD CONSTRAINT uq_membership_single_organization UNIQUE (account_id);
ALTER TABLE control.identity_accounts ADD COLUMN organization_id uuid REFERENCES control.organizations(id) ON DELETE RESTRICT;
UPDATE control.identity_accounts a SET organization_id=m.organization_id
FROM control.organization_memberships m WHERE a.id=m.account_id;
ALTER TABLE control.identity_accounts ADD CONSTRAINT uq_identity_account_scope UNIQUE (id,organization_id);
ALTER TABLE control.organization_memberships ADD CONSTRAINT fk_membership_account_scope
 FOREIGN KEY (account_id,organization_id) REFERENCES control.identity_accounts(id,organization_id) ON DELETE RESTRICT;
-- Once assigned, an account can never move to a different organization.
CREATE FUNCTION control.prevent_account_scope_change() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
BEGIN
 IF OLD.organization_id IS NOT NULL AND NEW.organization_id IS DISTINCT FROM OLD.organization_id THEN
  RAISE EXCEPTION 'Account organization cannot change' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER account_scope_immutable BEFORE UPDATE OF organization_id ON control.identity_accounts
FOR EACH ROW EXECUTE FUNCTION control.prevent_account_scope_change();
CREATE FUNCTION control.bind_account_scope() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
BEGIN
 UPDATE control.identity_accounts SET organization_id=NEW.organization_id
 WHERE id=NEW.account_id AND organization_id IS NULL;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER membership_scope_before_insert BEFORE INSERT ON control.organization_memberships
FOR EACH ROW EXECUTE FUNCTION control.bind_account_scope();
-- Incomplete enrollment records can be unassigned, but cannot resolve a membership/session.
-- Historical sessions longer than the approved maximum cause migration failure.
ALTER TABLE control.customer_sessions ADD CONSTRAINT ck_customer_session_maximum
 CHECK (expires_at-issued_at <= interval '12 hours');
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
        IF v_org=p_org AND v_revoked IS NULL AND v_issued<=v_now AND v_expiry>v_now THEN
            RETURN v_session;
        END IF;
        -- Never rebind or revive the same provider session.
        RETURN NULL;
    END IF;
    v_session := gen_random_uuid();
    INSERT INTO control.customer_sessions(id,account_id,organization_id,issued_at,expires_at)
    VALUES (v_session,v_account,p_org,v_now,v_now+interval '12 hours');
    INSERT INTO control.customer_session_bindings(issuer,subject,provider_session_id,account_id,session_id)
    VALUES (p_issuer,p_subject,p_sid,v_account,v_session);
    INSERT INTO control.session_lifecycle_audit(session_id,event_type,occurred_at)
    VALUES (v_session,'issued',v_now);
    RETURN v_session;
END
$function$;

REVOKE ALL ON FUNCTION control.issue_customer_session_core(text,text,text,uuid) FROM PUBLIC,platform_session_writer;
CREATE TABLE control.account_state_audit (
 id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
 account_id uuid NOT NULL REFERENCES control.identity_accounts(id) ON DELETE RESTRICT,
 organization_id uuid NOT NULL REFERENCES control.organizations(id) ON DELETE RESTRICT,
 event_type text NOT NULL CHECK (event_type IN ('suspended','reactivated')),
 occurred_at timestamptz NOT NULL
);
-- Account row updates serialize with issuance's FOR SHARE lock. The transaction
-- changes active state, revokes sessions and records audit together.
CREATE FUNCTION control.audit_account_state_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_now timestamptz := clock_timestamp();
BEGIN
 IF OLD.is_active IS NOT DISTINCT FROM NEW.is_active OR NEW.organization_id IS NULL THEN
  RETURN NEW;
 END IF;
 IF NOT NEW.is_active THEN
  WITH revoked AS (
   UPDATE control.customer_sessions SET revoked_at=greatest(v_now,issued_at)
    WHERE account_id=NEW.id AND organization_id=NEW.organization_id AND revoked_at IS NULL
    RETURNING id,revoked_at
  )
  INSERT INTO control.session_lifecycle_audit(session_id,event_type,occurred_at)
   SELECT id,'revoked',revoked_at FROM revoked ON CONFLICT (session_id,event_type) DO NOTHING;
 END IF;
 INSERT INTO control.account_state_audit(account_id,organization_id,event_type,occurred_at)
 VALUES (NEW.id,NEW.organization_id,CASE WHEN NEW.is_active THEN 'reactivated' ELSE 'suspended' END,v_now);
 RETURN NEW;
END
$fn$;
REVOKE ALL ON FUNCTION control.audit_account_state_change() FROM PUBLIC;
CREATE TRIGGER account_state_after_update AFTER UPDATE OF is_active ON control.identity_accounts
 FOR EACH ROW EXECUTE FUNCTION control.audit_account_state_change();
INSERT INTO control.schema_migrations(version,name) VALUES (7,'organization_owned_accounts');
\endif
COMMIT;
