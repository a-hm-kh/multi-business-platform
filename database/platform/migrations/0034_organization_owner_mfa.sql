-- Owner authentication prerequisite, not owner role/branch/operation authority.
-- Trusted maintenance designates an existing organization-owned account;
-- ordinary issuance and management cannot bypass mandatory MFA.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=34 AND name='organization_owner_mfa') AS already_applied \gset
\if :already_applied
\echo 'Migration 0034 already applied.'
\else
ALTER TABLE control.identity_accounts ADD COLUMN owner_mfa_required_since timestamptz;
ALTER TABLE control.customer_sessions ADD COLUMN owner_mfa_verified boolean NOT NULL DEFAULT false;
ALTER TABLE control.identity_accounts ADD CONSTRAINT ck_owner_mfa_organization
 CHECK(owner_mfa_required_since IS NULL OR organization_id IS NOT NULL);
CREATE FUNCTION control.protect_owner_mfa_designation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
BEGIN
 IF TG_OP='UPDATE' AND OLD.owner_mfa_required_since IS NOT NULL
 AND NEW.owner_mfa_required_since IS DISTINCT FROM OLD.owner_mfa_required_since THEN
  RAISE EXCEPTION 'Owner assurance designation cannot be weakened' USING ERRCODE='23514';
 END IF;
 -- The actual designation timestamp is server-owned; no backdating.
 IF NEW.owner_mfa_required_since IS NOT NULL THEN
  IF TG_OP='INSERT' THEN NEW.owner_mfa_required_since:=clock_timestamp();
  ELSIF OLD.owner_mfa_required_since IS NULL THEN NEW.owner_mfa_required_since:=clock_timestamp();
  END IF;
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER owner_mfa_designation_immutable BEFORE INSERT OR UPDATE OF owner_mfa_required_since
 ON control.identity_accounts FOR EACH ROW EXECUTE FUNCTION control.protect_owner_mfa_designation();

CREATE FUNCTION control.revoke_sessions_on_owner_designation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF OLD.owner_mfa_required_since IS NULL AND NEW.owner_mfa_required_since IS NOT NULL THEN
  WITH denied AS (
   UPDATE control.customer_sessions SET revoked_at=greatest(clock_timestamp(),issued_at)
   WHERE account_id=NEW.id AND organization_id=NEW.organization_id AND revoked_at IS NULL
   RETURNING id,revoked_at
  )
  INSERT INTO control.session_lifecycle_audit(session_id,event_type,occurred_at)
   SELECT id,'revoked',revoked_at FROM denied ON CONFLICT(session_id,event_type) DO NOTHING;
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER owner_designation_revokes_prior_sessions AFTER UPDATE OF owner_mfa_required_since
 ON control.identity_accounts FOR EACH ROW EXECUTE FUNCTION control.revoke_sessions_on_owner_designation();

CREATE FUNCTION control.protect_owner_session_assurance() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
BEGIN
 IF NEW.owner_mfa_verified IS DISTINCT FROM OLD.owner_mfa_verified THEN
  RAISE EXCEPTION 'Session assurance is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER owner_session_assurance_immutable BEFORE UPDATE OF owner_mfa_verified
 ON control.customer_sessions FOR EACH ROW EXECUTE FUNCTION control.protect_owner_session_assurance();

CREATE FUNCTION control.issue_customer_session_with_assurance(p_issuer text,p_subject text,p_sid text,p_org uuid,p_auth timestamptz,p_owner_mfa boolean)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_owner_since timestamptz; v_account uuid; v_session uuid; v_org uuid; v_row control.customer_sessions%ROWTYPE; v_now timestamptz;
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_org IS NULL OR p_auth IS NULL
 OR p_org='00000000-0000-0000-0000-000000000000'
 OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR btrim(p_issuer)=''
 OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject)=''
 OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)='' THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52401));
 IF EXISTS(SELECT 1 FROM control.provider_session_logout_barriers
 WHERE issuer=p_issuer AND subject=p_subject AND provider_session_id=p_sid) THEN RETURN NULL; END IF;
 SELECT a.id,a.owner_mfa_required_since INTO v_account,v_owner_since FROM control.external_identities e
 JOIN control.identity_accounts a ON a.id=e.account_id
 JOIN control.organization_memberships m ON m.account_id=a.id AND m.organization_id=p_org
 JOIN control.organizations o ON o.id=m.organization_id
 WHERE e.issuer=p_issuer AND e.subject=p_subject AND e.is_active AND a.is_active
 AND m.is_active AND a.organization_id=p_org AND o.status='active' FOR SHARE OF e,a,m,o;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF p_owner_mfa IS NULL OR p_owner_mfa IS DISTINCT FROM (v_owner_since IS NOT NULL)
 OR (v_owner_since IS NOT NULL AND p_auth<=v_owner_since) THEN RETURN NULL; END IF;
 SELECT s.* INTO v_row FROM control.customer_session_bindings b
 JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=b.account_id
 WHERE b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid FOR UPDATE OF s;
 v_now:=clock_timestamp();
 IF p_auth<=timestamptz '1970-01-01 00:00:00+00' OR p_auth>v_now OR p_auth<=v_now-interval '12 hours' THEN RETURN NULL; END IF;
 IF FOUND THEN
  IF v_row.organization_id=p_org AND v_row.account_id=v_account AND v_row.authenticated_at=p_auth
  AND v_row.owner_mfa_verified=p_owner_mfa AND v_row.revoked_at IS NULL AND v_row.issued_at<=v_now AND v_row.expires_at>v_now
  THEN RETURN v_row.id; END IF;
  RETURN NULL;
 END IF;
 v_session:=gen_random_uuid();
 INSERT INTO control.customer_sessions(id,account_id,organization_id,issued_at,expires_at,authenticated_at,owner_mfa_verified)
 VALUES(v_session,v_account,p_org,v_now,p_auth+interval '12 hours',p_auth,p_owner_mfa);
 INSERT INTO control.customer_session_bindings(issuer,subject,provider_session_id,account_id,session_id)
 VALUES(p_issuer,p_subject,p_sid,v_account,v_session);
 INSERT INTO control.session_lifecycle_audit(session_id,event_type,occurred_at) VALUES(v_session,'issued',v_now);
 RETURN v_session;
END
$fn$;
-- Keep existing ordinary signature and ACL; privileged caller cannot use it.
CREATE OR REPLACE FUNCTION control.issue_customer_session(p_issuer text,p_subject text,p_sid text,p_org uuid,p_auth timestamptz)
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT control.issue_customer_session_with_assurance(p_issuer,p_subject,p_sid,p_org,p_auth,false)
$fn$;
-- Only a dedicated server credential may call this after signature, exact
-- original-authentication and live MFA assurance checks. No request MFA flag.
CREATE FUNCTION control.issue_owner_customer_session(p_issuer text,p_subject text,p_sid text,p_org uuid,p_auth timestamptz)
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT control.issue_customer_session_with_assurance(p_issuer,p_subject,p_sid,p_org,p_auth,true)
$fn$;

-- Ordinary management stays closed to designated owners as both actor and
-- target, pending a separately verified owner management adapter.
CREATE OR REPLACE FUNCTION control.resolve_account_operation_actor(p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS TABLE(account_id uuid,session_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 RETURN QUERY
 SELECT a.id,s.id FROM control.customer_session_bindings b
 JOIN control.external_identities e ON e.issuer=b.issuer AND e.subject=b.subject AND e.account_id=b.account_id
 JOIN control.identity_accounts a ON a.id=b.account_id
 JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=a.id
 JOIN control.organization_memberships m ON m.account_id=a.id AND m.organization_id=s.organization_id
 JOIN control.organizations o ON o.id=m.organization_id
 WHERE b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid
 AND a.owner_mfa_required_since IS NULL AND s.organization_id=p_org AND a.organization_id=p_org AND e.is_active AND a.is_active
 AND m.is_active AND o.status='active' AND s.revoked_at IS NULL
 AND s.authenticated_at=p_auth AND p_auth<=clock_timestamp()
 AND p_auth>clock_timestamp()-interval '12 hours'
 AND s.issued_at<=clock_timestamp() AND s.expires_at>clock_timestamp()
 FOR SHARE OF b,e,a,s,m,o;
END
$fn$;

CREATE OR REPLACE FUNCTION control.can_manage_ordinary_account(p_org uuid,p_actor uuid,p_target uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_actor IS NULL OR p_target IS NULL OR p_actor=p_target THEN RETURN false; END IF;
 PERFORM 1 FROM control.account_manager_grants
 WHERE account_id=p_actor AND organization_id=p_org FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM 1 FROM control.identity_accounts a
 JOIN control.organization_memberships m ON m.account_id=a.id AND m.organization_id=a.organization_id
 WHERE a.id=p_target AND a.organization_id=p_org AND a.owner_mfa_required_since IS NULL AND a.is_active AND m.is_active FOR SHARE OF a,m;
 IF NOT FOUND THEN RETURN false; END IF;
 RETURN NOT EXISTS(SELECT 1 FROM control.account_manager_grants WHERE account_id=p_target AND organization_id=p_org)
 AND NOT EXISTS(SELECT 1 FROM control.enrollment_approver_grants WHERE account_id=p_target AND organization_id=p_org)
 AND NOT EXISTS(SELECT 1 FROM control.enrollment_activator_grants WHERE account_id=p_target AND organization_id=p_org)
 AND NOT EXISTS(SELECT 1 FROM control.enrollment_handoff_verifier_grants WHERE account_id=p_target AND organization_id=p_org);
END
$fn$;

REVOKE ALL ON FUNCTION control.protect_owner_mfa_designation(),control.revoke_sessions_on_owner_designation(),
 control.protect_owner_session_assurance(),control.issue_customer_session_with_assurance(text,text,text,uuid,timestamptz,boolean),
 control.issue_owner_customer_session(text,text,text,uuid,timestamptz),
 control.resolve_account_operation_actor(uuid,text,text,text,timestamptz),
 control.can_manage_ordinary_account(uuid,uuid,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(34,'organization_owner_mfa');
\endif
COMMIT;
