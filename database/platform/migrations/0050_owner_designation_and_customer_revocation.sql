-- Scoped owner authentication designation and durable customer revocation.
-- No business role grant, owner demotion, production credentials or public endpoint.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=50 AND name='owner_designation_and_customer_revocation') AS already_applied \gset
\if :already_applied
\echo 'Migration 0050 already applied.'
\else
CREATE TABLE control.owner_designation_grants (
 grant_id uuid NOT NULL REFERENCES control.platform_administrator_grants(id) ON DELETE RESTRICT,
 organization_id uuid NOT NULL REFERENCES control.organizations(id) ON DELETE RESTRICT,
 PRIMARY KEY(grant_id,organization_id)
);
CREATE TABLE control.owner_designation_audit (
 request_id uuid PRIMARY KEY CHECK(request_id<>'00000000-0000-0000-0000-000000000000'),
 organization_id uuid NOT NULL REFERENCES control.organizations(id) ON DELETE RESTRICT,
 account_id uuid NOT NULL UNIQUE REFERENCES control.identity_accounts(id) ON DELETE RESTRICT,
 issuer text COLLATE "C" NOT NULL,
 subject text COLLATE "C" NOT NULL,
 actor_session_id uuid NOT NULL REFERENCES control.platform_administrator_sessions(id) ON DELETE RESTRICT,
 designated_at timestamptz NOT NULL
);
REVOKE ALL ON TABLE control.owner_designation_grants,control.owner_designation_audit
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- This grants the target mandatory owner authentication assurance only.
-- An independent explicit scoped central grant and current fresh administrator
-- MFA session are required. No role, entitlement, or business authority is assigned.
CREATE FUNCTION control.designate_owner_authentication(p_request uuid,p_org uuid,p_account uuid,p_target_issuer text,
 p_actor_issuer text,p_actor_subject text,p_actor_sid text,p_actor_auth timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_grant uuid; v_subject text; v_designated timestamptz;
BEGIN
 IF p_request IS NULL OR p_request='00000000-0000-0000-0000-000000000000'
 OR p_org IS NULL OR p_account IS NULL OR p_target_issuer IS NULL OR p_target_issuer !~ '/realms/business$'
 OR p_actor_auth IS NULL OR p_actor_auth>clock_timestamp() OR p_actor_auth<=clock_timestamp()-interval '5 minutes'
 THEN RETURN false; END IF;
 v_actor:=control.resolve_platform_administrator_session(p_actor_issuer,p_actor_subject,p_actor_sid,p_actor_auth);
 IF v_actor IS NULL THEN RETURN false; END IF;
 SELECT s.grant_id INTO v_grant FROM control.platform_administrator_sessions s
 JOIN control.platform_administrator_grants g ON g.id=s.grant_id
 WHERE s.id=v_actor AND s.revoked_at IS NULL AND g.is_active FOR SHARE OF s,g;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM 1 FROM control.owner_designation_grants WHERE grant_id=v_grant AND organization_id=p_org FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_request::text,52500));
 PERFORM pg_advisory_xact_lock_shared(hashtextextended(p_target_issuer,52446));
 IF EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines WHERE issuer=p_target_issuer) THEN RETURN false; END IF;
 SELECT e.subject,a.owner_mfa_required_since INTO STRICT v_subject,v_designated
 FROM control.identity_accounts a JOIN control.external_identities e ON e.account_id=a.id
 JOIN control.organization_memberships m ON m.account_id=a.id AND m.organization_id=a.organization_id
 JOIN control.organizations o ON o.id=a.organization_id
 WHERE a.id=p_account AND a.organization_id=p_org AND a.is_active AND e.is_active
 AND e.issuer=p_target_issuer AND m.is_active AND o.status='active'
 AND NOT EXISTS(SELECT 1 FROM control.identity_recovery_cases r WHERE r.issuer=e.issuer AND r.subject=e.subject AND r.completed_at IS NULL)
 FOR UPDATE OF a FOR SHARE OF e,m,o;
 IF control.resolve_platform_administrator_session(p_actor_issuer,p_actor_subject,p_actor_sid,p_actor_auth) IS DISTINCT FROM v_actor
 THEN RETURN false; END IF;
 IF v_designated IS NOT NULL THEN
  RETURN EXISTS(SELECT 1 FROM control.owner_designation_audit d WHERE d.request_id=p_request AND d.organization_id=p_org
    AND d.account_id=p_account AND d.issuer=p_target_issuer AND d.subject=v_subject AND d.actor_session_id=v_actor
    AND d.designated_at=v_designated);
 END IF;
 IF EXISTS(SELECT 1 FROM control.owner_designation_audit WHERE request_id=p_request OR account_id=p_account) THEN RETURN false; END IF;
 UPDATE control.identity_accounts SET owner_mfa_required_since=clock_timestamp()
 WHERE id=p_account AND organization_id=p_org AND owner_mfa_required_since IS NULL
 RETURNING owner_mfa_required_since INTO v_designated;
 IF NOT FOUND THEN RETURN false; END IF;
 -- The immutable designation trigger supplies the timestamp and revokes old sessions.
 -- Advance credential cutoff as well; no earlier authentication can be reused.
 PERFORM control.invalidate_security_subject(p_target_issuer,v_subject);
 INSERT INTO control.owner_designation_audit(request_id,organization_id,account_id,issuer,subject,actor_session_id,designated_at)
 VALUES(p_request,p_org,p_account,p_target_issuer,v_subject,v_actor,v_designated);
 RETURN true;
 EXCEPTION WHEN no_data_found OR too_many_rows THEN RETURN false;
END
$fn$;
REVOKE ALL ON FUNCTION control.designate_owner_authentication(uuid,uuid,uuid,text,text,text,text,timestamptz)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Preserve the ordinary actor boundary; no owner grant is inferred.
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
 AND (a.credential_reauthenticate_after IS NULL OR p_auth>a.credential_reauthenticate_after)
 AND NOT EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=p_issuer)
 AND NOT EXISTS(SELECT 1 FROM control.provider_session_logout_barriers l WHERE l.issuer=p_issuer AND l.subject=p_subject AND l.provider_session_id=p_sid)
 AND NOT EXISTS(SELECT 1 FROM control.identity_recovery_cases r WHERE r.issuer=p_issuer AND r.subject=p_subject AND r.completed_at IS NULL)
 FOR SHARE OF b,e,a,s,m,o;
END
$fn$;

CREATE FUNCTION control.resolve_owner_session_actor(p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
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
 AND EXISTS(SELECT 1 FROM control.owner_provider_mfa_observations v WHERE v.account_id=a.id AND v.issuer=p_issuer AND v.subject=p_subject AND v.designation_at=a.owner_mfa_required_since AND p_auth>v.observed_at) AND s.organization_id=p_org AND a.organization_id=p_org AND e.is_active AND a.is_active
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





CREATE FUNCTION control.list_owner_sessions(p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_result jsonb;
BEGIN
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_owner_session_actor(p_org,p_issuer,p_subject,p_sid,p_auth);
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(q) ORDER BY q.issued_at DESC,q.session_id),'[]'::jsonb) INTO v_result
 FROM (SELECT id AS session_id,issued_at,expires_at,id=v_session AS is_current
 FROM control.customer_sessions WHERE account_id=v_actor AND organization_id=p_org
 AND revoked_at IS NULL AND issued_at<=clock_timestamp() AND (expires_at IS NULL OR expires_at>clock_timestamp())
 ORDER BY issued_at DESC,id LIMIT 100) q;
 RETURN v_result;
END
$fn$;

CREATE FUNCTION control.revoke_owner_session(p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_target_session uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_row control.customer_sessions%ROWTYPE; v_now timestamptz;
BEGIN
 IF p_org IS NULL OR p_target_session IS NULL THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_org::text,52404));
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_owner_session_actor(p_org,p_issuer,p_subject,p_sid,p_auth);
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO v_row FROM control.customer_sessions
 WHERE id=p_target_session AND account_id=v_actor AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 IF v_row.revoked_at IS NOT NULL THEN RETURN true; END IF;
 v_now:=greatest(clock_timestamp(),v_row.issued_at);
 UPDATE control.customer_sessions SET revoked_at=v_now WHERE id=p_target_session;
 INSERT INTO control.session_lifecycle_audit(session_id,event_type,occurred_at)
 VALUES(p_target_session,'revoked',v_now);
 INSERT INTO control.account_management_audit(organization_id,actor_account_id,actor_session_id,target_account_id,target_session_id,action,occurred_at)
 VALUES(p_org,v_actor,v_session,v_actor,p_target_session,'session_revoked',v_now);
 RETURN true;
END
$fn$;

REVOKE ALL ON FUNCTION control.resolve_owner_session_actor(uuid,text,text,text,timestamptz),
 control.list_owner_sessions(uuid,text,text,text,timestamptz),
 control.revoke_owner_session(uuid,text,text,text,timestamptz,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- All locally revoked customer sessions create a durable obligation; an immutable binding
-- is required for upstream reconciliation to reconcile the exact upstream session.
-- Signed receipts and verified absence are separate types of evidence.
CREATE TABLE control.customer_revocation_reconciliation (
 session_id uuid PRIMARY KEY REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 queued_at timestamptz NOT NULL,
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0),
 lease_id uuid,
 lease_until timestamptz,
 provider_absence_observed_at timestamptz,
 CHECK((lease_id IS NULL)=(lease_until IS NULL)),
 CHECK(provider_absence_observed_at IS NULL OR provider_absence_observed_at>=queued_at)
);
REVOKE ALL ON TABLE control.customer_revocation_reconciliation
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

INSERT INTO control.customer_revocation_reconciliation(session_id,queued_at)
 SELECT s.id,s.revoked_at FROM control.customer_sessions s
 WHERE s.revoked_at IS NOT NULL ON CONFLICT DO NOTHING;

-- Queue on the session's actual denial transition, even before a binding
-- exists. A worker cannot claim an unbound row. This avoids a lost queue
-- obligation when revocation and binding creation race.
CREATE FUNCTION control.queue_customer_revocation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NEW.revoked_at IS NOT NULL THEN
  INSERT INTO control.customer_revocation_reconciliation(session_id,queued_at)
  VALUES(NEW.id,NEW.revoked_at) ON CONFLICT(session_id) DO NOTHING;
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER customer_revocation_reconciliation_after_denial AFTER INSERT OR UPDATE OF revoked_at ON control.customer_sessions
 FOR EACH ROW EXECUTE FUNCTION control.queue_customer_revocation();

-- Dedicated worker may claim only a committed denied session from its
-- configured issuer. Signed logout receipts close the need for a worker
-- claim, not the permanent local denial. No external call under DB locks.
CREATE FUNCTION control.claim_customer_revocation(p_issuer text)
RETURNS TABLE(session_id uuid,lease_id uuid,issuer text,subject text,provider_session_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 RETURN QUERY WITH picked AS (
 SELECT q.session_id FROM control.customer_revocation_reconciliation q
 JOIN control.customer_sessions s ON s.id=q.session_id
 JOIN control.customer_session_bindings b ON b.session_id=s.id AND b.account_id=s.account_id
 WHERE b.issuer=p_issuer AND p_issuer ~ '/realms/business$' AND s.revoked_at IS NOT NULL
 AND q.provider_absence_observed_at IS NULL AND (q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
 AND NOT EXISTS(SELECT 1 FROM control.provider_logout_receipts r WHERE r.issuer=b.issuer AND r.subject=b.subject AND r.provider_session_id=b.provider_session_id)
 ORDER BY q.queued_at,q.session_id LIMIT 1 FOR UPDATE OF q SKIP LOCKED
 ), claimed AS (
 UPDATE control.customer_revocation_reconciliation q SET lease_id=gen_random_uuid(),
 lease_until=clock_timestamp()+interval '2 minutes',attempts=q.attempts+1
 FROM picked p WHERE q.session_id=p.session_id RETURNING q.session_id,q.lease_id
 ) SELECT c.session_id,c.lease_id,b.issuer,b.subject,b.provider_session_id FROM claimed c
 JOIN control.customer_session_bindings b ON b.session_id=c.session_id;
END
$fn$;

CREATE FUNCTION control.observe_customer_provider_absence(p_session uuid,p_lease uuid,p_issuer text,p_subject text,p_sid text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 UPDATE control.customer_revocation_reconciliation q
 SET provider_absence_observed_at=greatest(clock_timestamp(),q.queued_at),lease_id=NULL,lease_until=NULL
 FROM control.customer_sessions s JOIN control.customer_session_bindings b ON b.session_id=s.id AND b.account_id=s.account_id
 WHERE q.session_id=p_session AND s.id=q.session_id AND q.lease_id=p_lease AND q.lease_until>clock_timestamp()
 AND q.provider_absence_observed_at IS NULL AND s.revoked_at IS NOT NULL AND p_issuer ~ '/realms/business$'
 AND b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid;
 RETURN FOUND;
END
$fn$;

-- Immediate own current-session logout from signature-verified original
-- identity even if introspection is down. No provider receipt is fabricated;
-- the durable reconciliation worker handles upstream removal.
CREATE FUNCTION control.logout_own_customer_session(p_issuer text,p_subject text,p_sid text,p_org uuid,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_row control.customer_sessions%ROWTYPE; v_now timestamptz;
BEGIN
 IF p_issuer IS NULL OR p_issuer !~ '/realms/business$' OR p_auth IS NULL OR p_auth>clock_timestamp()
 OR p_auth<=clock_timestamp()-interval '12 hours' THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52401));
 SELECT s.* INTO v_row FROM control.customer_session_bindings b
 JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=b.account_id
 WHERE b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid
 AND s.organization_id=p_org AND s.authenticated_at=p_auth FOR UPDATE OF s;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF v_row.revoked_at IS NOT NULL THEN RETURN v_row.id; END IF;
 v_now:=greatest(clock_timestamp(),v_row.issued_at);
 UPDATE control.customer_sessions SET revoked_at=v_now WHERE id=v_row.id;
 INSERT INTO control.session_lifecycle_audit(session_id,event_type,occurred_at) VALUES(v_row.id,'revoked',v_now)
 ON CONFLICT(session_id,event_type) DO NOTHING;
 RETURN v_row.id;
END
$fn$;
REVOKE ALL ON FUNCTION control.queue_customer_revocation(),
 control.claim_customer_revocation(text),control.observe_customer_provider_absence(uuid,uuid,text,text,text),
 control.logout_own_customer_session(text,text,text,uuid,timestamptz)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

INSERT INTO control.schema_migrations(version,name) VALUES(50,'owner_designation_and_customer_revocation');
\endif
COMMIT;
