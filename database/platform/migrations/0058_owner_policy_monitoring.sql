-- Periodic live policy evidence is distinct from the original enforcement
-- observation. Auditing does not extend an authentication deadline or force
-- a new login merely because a healthy check is repeated.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=58 AND name='owner_policy_monitoring') AS already_applied \gset
\if :already_applied
\echo 'Migration 0058 already applied.'
\else
CREATE TABLE control.owner_provider_policy_audits (
 account_id uuid PRIMARY KEY REFERENCES control.owner_provider_mfa_observations(account_id) ON DELETE CASCADE,
 last_verified_at timestamptz NOT NULL
);
REVOKE ALL ON TABLE control.owner_provider_policy_audits FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.initialize_owner_policy_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 INSERT INTO control.owner_provider_policy_audits(account_id,last_verified_at) VALUES(NEW.account_id,NEW.observed_at);
 RETURN NEW;
END
$fn$;
CREATE TRIGGER owner_policy_first_audit AFTER INSERT ON control.owner_provider_mfa_observations
 FOR EACH ROW EXECUTE FUNCTION control.initialize_owner_policy_audit();

-- The adapter has independently rechecked the actual provider realm, client,
-- browser executions, direct owner role and subject before recording this.
-- No timestamp can be supplied by the caller.
CREATE FUNCTION control.record_owner_policy_audit(p_org uuid,p_account uuid,p_issuer text,p_subject text,p_designation timestamptz,p_role uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NOT control.matches_owner_provider_mfa_observation(p_org,p_account,p_issuer,p_subject,p_designation,p_role)
 THEN RETURN false; END IF;
 PERFORM 1 FROM control.owner_provider_mfa_observations v WHERE v.account_id=p_account AND v.issuer=p_issuer
 AND v.subject=p_subject AND v.designation_at=p_designation AND v.provider_role_id=p_role FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO control.owner_provider_policy_audits(account_id,last_verified_at) VALUES(p_account,clock_timestamp())
 ON CONFLICT(account_id) DO UPDATE SET last_verified_at=greatest(control.owner_provider_policy_audits.last_verified_at,EXCLUDED.last_verified_at);
 RETURN true;
END
$fn$;

-- Oldest or never observed audit first. No unbounded scan or automatic role
-- assignment; an invalidated owner remains denied pending explicit repair.
CREATE FUNCTION control.list_due_owner_policy_audits(p_issuer text)
RETURNS TABLE(organization_id uuid,account_id uuid)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT a.organization_id,o.account_id FROM control.owner_provider_mfa_observations o
 JOIN control.identity_accounts a ON a.id=o.account_id
 LEFT JOIN control.owner_provider_policy_audits v ON v.account_id=o.account_id
 WHERE o.issuer=p_issuer AND p_issuer ~ '/realms/business$' AND a.is_active
 AND (v.last_verified_at IS NULL OR v.last_verified_at<=clock_timestamp()-interval '2 minutes')
 ORDER BY v.last_verified_at NULLS FIRST,o.account_id LIMIT 16
$fn$;

-- Old observations are not backfilled as fresh. They need a real audit.
-- Five-minute freshness is a provider-health requirement, NOT an idle timeout.
CREATE OR REPLACE VIEW control.owner_provider_mfa_eligibility AS
 SELECT o.account_id,o.issuer,o.subject,o.designation_at,o.observed_at FROM control.owner_provider_mfa_observations o
 JOIN control.owner_provider_policy_audits v ON v.account_id=o.account_id
 WHERE v.last_verified_at>clock_timestamp()-interval '5 minutes';

CREATE OR REPLACE FUNCTION control.issue_owner_customer_session(p_issuer text,p_subject text,p_sid text,p_org uuid,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM control.owner_provider_mfa_eligibility e
 JOIN control.identity_accounts a ON a.id=e.account_id
 JOIN control.external_identities x ON x.account_id=a.id AND x.issuer=e.issuer AND x.subject=e.subject
 WHERE a.organization_id=p_org AND a.owner_mfa_required_since=e.designation_at
 AND e.issuer=p_issuer AND e.subject=p_subject AND p_auth>e.observed_at AND a.is_active AND x.is_active)
 THEN RETURN NULL; END IF;
 RETURN control.issue_customer_session_with_assurance(p_issuer,p_subject,p_sid,p_org,p_auth,true);
END
$fn$;

CREATE OR REPLACE FUNCTION control.resolve_enrollment_approver(p_issuer text,p_subject text,p_sid text,p_org uuid)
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
 JOIN control.enrollment_approver_grants g ON g.account_id=a.id AND g.organization_id=o.id
 WHERE b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid
 AND s.organization_id=p_org AND a.organization_id=p_org AND e.is_active AND a.is_active
 AND m.is_active AND o.status='active' AND s.revoked_at IS NULL
 AND s.issued_at<=clock_timestamp() AND s.expires_at>clock_timestamp()
 AND s.authenticated_at<=clock_timestamp() AND s.authenticated_at>clock_timestamp()-interval '12 hours'
 AND (a.credential_reauthenticate_after IS NULL OR s.authenticated_at>a.credential_reauthenticate_after)
 AND (a.owner_mfa_required_since IS NULL OR (s.owner_mfa_verified AND s.authenticated_at>a.owner_mfa_required_since
 AND EXISTS(SELECT 1 FROM control.owner_provider_mfa_eligibility v WHERE v.account_id=a.id
 AND v.issuer=p_issuer AND v.subject=p_subject AND v.designation_at=a.owner_mfa_required_since
 AND s.authenticated_at>v.observed_at)))
 AND NOT EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=p_issuer)
 AND NOT EXISTS(SELECT 1 FROM control.identity_recovery_cases r WHERE r.issuer=p_issuer AND r.subject=p_subject AND r.completed_at IS NULL)
 FOR SHARE OF b,e,a,s,m,o,g;
END
$fn$;

CREATE OR REPLACE FUNCTION control.resolve_initial_contact_session(p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_mfa boolean)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_scope uuid; v_required boolean; v_session uuid; v_now timestamptz:=clock_timestamp();
BEGIN
 IF p_auth IS NULL OR p_mfa IS NULL OR p_auth>v_now OR p_auth<=v_now-interval '5 minutes'
 OR p_sid IS NULL OR char_length(p_sid) NOT BETWEEN 1 AND 512 THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended(p_issuer,52446));
 IF EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=p_issuer) THEN RETURN NULL; END IF;
 SELECT scope_id,requires_mfa INTO v_scope,v_required FROM control.lock_security_subject(p_issuer,p_subject);
 IF NOT FOUND OR (v_required AND NOT p_mfa)
 OR EXISTS(SELECT 1 FROM control.identity_recovery_cases r WHERE r.issuer=p_issuer AND r.subject=p_subject AND r.completed_at IS NULL)
 THEN RETURN NULL; END IF;
 IF p_issuer ~ '/realms/platform-admin$' THEN
  v_session:=control.resolve_platform_administrator_session(p_issuer,p_subject,p_sid,p_auth);
  PERFORM 1 FROM control.platform_administrator_sessions s WHERE s.id=v_session AND s.revoked_at IS NULL FOR SHARE;
  IF NOT FOUND THEN RETURN NULL; END IF;
 ELSIF p_issuer ~ '/realms/business$' THEN
  SELECT s.id INTO v_session FROM control.customer_session_bindings b
  JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=b.account_id
  JOIN control.identity_accounts a ON a.id=s.account_id
  WHERE b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid
  AND s.organization_id=v_scope AND s.authenticated_at=p_auth AND s.revoked_at IS NULL
  AND s.issued_at<=v_now AND s.expires_at>v_now
  AND (a.credential_reauthenticate_after IS NULL OR p_auth>a.credential_reauthenticate_after)
  AND (NOT v_required OR (s.owner_mfa_verified AND p_auth>a.owner_mfa_required_since
    AND EXISTS(SELECT 1 FROM control.owner_provider_mfa_eligibility v
      WHERE v.account_id=a.id AND v.issuer=p_issuer AND v.subject=p_subject
      AND v.designation_at=a.owner_mfa_required_since AND p_auth>v.observed_at)))
  AND NOT EXISTS(SELECT 1 FROM control.provider_session_logout_barriers l
   WHERE l.issuer=p_issuer AND l.subject=p_subject AND l.provider_session_id=p_sid)
  FOR SHARE OF s;
  IF NOT FOUND THEN RETURN NULL; END IF;
 ELSE RETURN NULL; END IF;
 RETURN v_session;
END
$fn$;

CREATE OR REPLACE FUNCTION control.require_owner_policy_on_binding() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 PERFORM 1 FROM control.identity_accounts a JOIN control.customer_sessions s ON s.account_id=a.id
 WHERE a.id=NEW.account_id AND s.id=NEW.session_id AND a.owner_mfa_required_since IS NOT NULL FOR SHARE OF a;
 IF FOUND AND NOT EXISTS(SELECT 1 FROM control.owner_provider_mfa_eligibility v
 JOIN control.identity_accounts a ON a.id=v.account_id
 JOIN control.customer_sessions s ON s.account_id=a.id
 WHERE v.account_id=NEW.account_id AND v.issuer=NEW.issuer AND v.subject=NEW.subject
 AND s.id=NEW.session_id AND s.owner_mfa_verified AND v.designation_at=a.owner_mfa_required_since
 AND s.authenticated_at>v.observed_at) THEN
  RAISE EXCEPTION 'Owner session requires current provider MFA policy' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
$fn$;

CREATE OR REPLACE FUNCTION control.resolve_owner_session_actor(p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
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
 AND a.owner_mfa_required_since IS NOT NULL AND s.owner_mfa_verified AND p_auth>a.owner_mfa_required_since
 AND EXISTS(SELECT 1 FROM control.owner_provider_mfa_eligibility v WHERE v.account_id=a.id AND v.issuer=p_issuer AND v.subject=p_subject AND v.designation_at=a.owner_mfa_required_since AND p_auth>v.observed_at) AND s.organization_id=p_org AND a.organization_id=p_org AND e.is_active AND a.is_active
 AND m.is_active AND o.status='active' AND s.revoked_at IS NULL
 AND s.authenticated_at=p_auth AND p_auth<=clock_timestamp()
 AND p_auth>clock_timestamp()-interval '12 hours'
 AND s.issued_at<=clock_timestamp() AND s.expires_at>clock_timestamp()
 AND (a.credential_reauthenticate_after IS NULL OR p_auth>a.credential_reauthenticate_after)
 AND NOT EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=p_issuer)
 AND NOT EXISTS(SELECT 1 FROM control.provider_session_logout_barriers l WHERE l.issuer=p_issuer AND l.subject=p_subject AND l.provider_session_id=p_sid)
 AND NOT EXISTS(SELECT 1 FROM control.identity_recovery_cases r WHERE r.issuer=p_issuer AND r.subject=p_subject AND r.completed_at IS NULL)
 FOR SHARE OF b,e,a,s,m,o;
END
$fn$;

REVOKE ALL ON FUNCTION control.initialize_owner_policy_audit(),control.record_owner_policy_audit(uuid,uuid,text,text,timestamptz,uuid),
 control.list_due_owner_policy_audits(text) FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(58,'owner_policy_monitoring');
\endif
COMMIT;
