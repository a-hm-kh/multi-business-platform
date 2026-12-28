-- Phase 1B coding batch. Bind current identity eligibility to known gaps,
-- restrict owner provider policy reconciliation and bind enrollment mail to
-- an independently approved exact reservation. No production service grants.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=47 AND name='identity_integration_boundaries') AS already_applied \gset
\if :already_applied
\echo 'Migration 0047 already applied.'
\else
-- Expose only issuer denial, not evidence, incident details or mutation.
CREATE VIEW control.active_provider_event_denials AS
 SELECT issuer FROM control.provider_event_gap_quarantines;
REVOKE ALL ON TABLE control.active_provider_event_denials FROM PUBLIC,platform_session_writer,platform_enrollment_writer;
GRANT SELECT ON TABLE control.active_provider_event_denials TO platform_runtime;

CREATE FUNCTION control.ensure_provider_event_gap(p_issuer text,p_reason text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_issuer IS NULL OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR p_issuer !~ '/realms/(business|platform-admin)$'
 OR p_reason IS NULL OR p_reason NOT IN ('overflow','unverifiable_history') THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_issuer,52446));
 IF EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines WHERE issuer=p_issuer) THEN RETURN true; END IF;
 RETURN control.quarantine_provider_event_gap(p_issuer,gen_random_uuid(),p_reason);
END
$fn$;
REVOKE ALL ON FUNCTION control.ensure_provider_event_gap(text,text) FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Guard even an alternate trusted session-binding writer. A failed
-- binding rolls back its enclosing transaction, never leaves an eligible
-- session. Keep the existing issuance realm lock ordering.
CREATE FUNCTION control.deny_quarantined_customer_binding() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 PERFORM pg_advisory_xact_lock_shared(hashtextextended(NEW.issuer,52446));
 IF EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines WHERE issuer=NEW.issuer)
 THEN RAISE EXCEPTION 'Issuer identity access quarantined' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER customer_binding_requires_unquarantined_issuer BEFORE INSERT ON control.customer_session_bindings
 FOR EACH ROW EXECUTE FUNCTION control.deny_quarantined_customer_binding();
REVOKE ALL ON FUNCTION control.deny_quarantined_customer_binding() FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Record provider-side MFA enforcement only for an already designated owner.
-- This table grants no organization role. The provider adapter must observe
-- the exact role and the absence of earlier sessions before recording.
CREATE TABLE control.owner_provider_mfa_observations (
 account_id uuid PRIMARY KEY REFERENCES control.identity_accounts(id) ON DELETE RESTRICT,
 issuer text COLLATE "C" NOT NULL,
 subject text COLLATE "C" NOT NULL,
 designation_at timestamptz NOT NULL,
 provider_role_id uuid NOT NULL CHECK(provider_role_id<>'00000000-0000-0000-0000-000000000000'),
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(observed_at>=designation_at)
);
REVOKE ALL ON TABLE control.owner_provider_mfa_observations FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
CREATE FUNCTION control.resolve_owner_provider_mfa_target(p_org uuid,p_account uuid,p_issuer text)
RETURNS TABLE(subject text,designation_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_issuer IS NULL OR p_issuer !~ '/realms/business$' THEN RETURN; END IF;
 RETURN QUERY SELECT e.subject,a.owner_mfa_required_since FROM control.identity_accounts a
 JOIN control.external_identities e ON e.account_id=a.id
 JOIN control.organization_memberships m ON m.account_id=a.id AND m.organization_id=a.organization_id
 JOIN control.organizations o ON o.id=a.organization_id
 WHERE a.id=p_account AND a.organization_id=p_org AND a.is_active AND e.is_active
 AND m.is_active AND o.status='active' AND e.issuer=p_issuer AND a.owner_mfa_required_since IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=p_issuer)
 AND NOT EXISTS(SELECT 1 FROM control.identity_recovery_cases r WHERE r.issuer=e.issuer AND r.subject=e.subject AND r.completed_at IS NULL)
 FOR SHARE OF a,e,m,o;
END
$fn$;
CREATE FUNCTION control.record_owner_provider_mfa_observation(p_org uuid,p_account uuid,p_issuer text,p_subject text,p_designation timestamptz,p_role uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_subject text; v_designation timestamptz;
BEGIN
 IF p_role IS NULL OR p_role='00000000-0000-0000-0000-000000000000' THEN RETURN false; END IF;
 SELECT t.subject,t.designation_at INTO v_subject,v_designation
 FROM control.resolve_owner_provider_mfa_target(p_org,p_account,p_issuer) t;
 IF NOT FOUND OR v_subject IS DISTINCT FROM p_subject OR v_designation IS DISTINCT FROM p_designation THEN RETURN false; END IF;
 INSERT INTO control.owner_provider_mfa_observations(account_id,issuer,subject,designation_at,provider_role_id)
 VALUES(p_account,p_issuer,p_subject,p_designation,p_role) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN
  RETURN EXISTS(SELECT 1 FROM control.owner_provider_mfa_observations e WHERE e.account_id=p_account
   AND e.issuer=p_issuer AND e.subject=p_subject AND e.designation_at=p_designation AND e.provider_role_id=p_role);
 END IF;
 -- Invalidate any local session issued during the distributed transition.
 PERFORM control.invalidate_security_subject(p_issuer,p_subject);
 RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION control.resolve_owner_provider_mfa_target(uuid,uuid,text),
 control.record_owner_provider_mfa_observation(uuid,uuid,text,text,timestamptz,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Independently approved channel, not a provider email assertion or a
-- request-provided destination at send time. No mutable replacement.
CREATE TABLE control.enrollment_recipient_channels (
 request_id uuid PRIMARY KEY REFERENCES control.provider_enrollment_reservations(request_id) ON DELETE RESTRICT,
 organization_id uuid NOT NULL,
 issuer text COLLATE "C" NOT NULL,
 provider_subject uuid NOT NULL,
 email text COLLATE "C" NOT NULL CHECK(char_length(email) BETWEEN 3 AND 254 AND email !~ '[[:cntrl:][:space:]]' AND position('@' in email)>1),
 approval_evidence uuid NOT NULL UNIQUE CHECK(approval_evidence<>'00000000-0000-0000-0000-000000000000'),
 approved_session_id uuid NOT NULL REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 delivered_at timestamptz
);
REVOKE ALL ON TABLE control.enrollment_recipient_channels FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
CREATE FUNCTION control.approve_enrollment_recipient_channel(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_email text,p_evidence uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_r control.provider_enrollment_reservations%ROWTYPE;
BEGIN
 IF p_evidence IS NULL OR p_evidence='00000000-0000-0000-0000-000000000000' OR p_email IS NULL
 OR char_length(p_email) NOT BETWEEN 3 AND 254 OR p_email ~ '[[:cntrl:][:space:]]' OR position('@' in p_email)<=1
 OR p_auth IS NULL OR p_auth>clock_timestamp() OR p_auth<=clock_timestamp()-interval '5 minutes' THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_enrollment_approver(p_issuer,p_subject,p_sid,p_org);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=v_session AND authenticated_at=p_auth) THEN RETURN false; END IF;
 PERFORM 1 FROM control.enrollment_handoff_verifier_grants WHERE account_id=v_actor AND organization_id=p_org FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO v_r FROM control.provider_enrollment_reservations WHERE request_id=p_request AND organization_id=p_org
 AND issuer=p_issuer AND provider_subject IS NOT NULL AND expires_at>clock_timestamp() FOR UPDATE;
 IF NOT FOUND OR v_r.reserved_by=v_actor OR v_r.reserved_session_id=v_session
 OR NOT EXISTS(SELECT 1 FROM control.approved_enrollments WHERE request_id=p_request AND cancelled_at IS NULL AND activated_at IS NULL)
 THEN RETURN false; END IF;
 INSERT INTO control.enrollment_recipient_channels(request_id,organization_id,issuer,provider_subject,email,approval_evidence,approved_session_id)
 VALUES(p_request,p_org,p_issuer,v_r.provider_subject,p_email,p_evidence,v_session) ON CONFLICT DO NOTHING;
 RETURN EXISTS(SELECT 1 FROM control.enrollment_recipient_channels c WHERE c.request_id=p_request AND c.organization_id=p_org
 AND c.issuer=p_issuer AND c.provider_subject=v_r.provider_subject AND c.email=p_email
 AND c.approval_evidence=p_evidence AND c.approved_session_id=v_session);
END
$fn$;
CREATE FUNCTION control.issue_bound_recipient_handoff(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,
 p_nonce uuid,p_target uuid,p_credential uuid,p_digest bytea)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_session uuid; v_email text;
BEGIN
 IF p_auth IS NULL OR p_auth>clock_timestamp() OR p_auth<=clock_timestamp()-interval '5 minutes' THEN RETURN NULL; END IF;
 SELECT session_id INTO v_session FROM control.resolve_enrollment_approver(p_issuer,p_subject,p_sid,p_org);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=v_session AND authenticated_at=p_auth) THEN RETURN NULL; END IF;
 SELECT c.email INTO v_email FROM control.enrollment_recipient_channels c WHERE c.request_id=p_request AND c.organization_id=p_org
 AND c.issuer=p_issuer AND c.provider_subject=p_target AND c.delivered_at IS NULL FOR SHARE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF NOT control.issue_recipient_handoff(p_request,p_org,p_issuer,p_subject,p_sid,p_nonce,p_target,p_credential,p_digest) THEN RETURN NULL; END IF;
 RETURN v_email;
END
$fn$;
CREATE FUNCTION control.ack_bound_recipient_handoff(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_session uuid; v_now timestamptz:=clock_timestamp();
BEGIN
 IF p_auth IS NULL OR p_auth>v_now OR p_auth<=v_now-interval '5 minutes' THEN RETURN false; END IF;
 IF control.resolve_recipient_handoff_nonce(p_request,p_org,p_issuer,p_subject,p_sid) IS NULL THEN RETURN false; END IF;
 SELECT session_id INTO v_session FROM control.resolve_enrollment_approver(p_issuer,p_subject,p_sid,p_org);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=v_session AND authenticated_at=p_auth) THEN RETURN false; END IF;
 UPDATE control.enrollment_recipient_channels c SET delivered_at=v_now
 FROM control.recipient_handoff_challenges h
 WHERE c.request_id=p_request AND c.organization_id=p_org AND c.issuer=p_issuer AND c.delivered_at IS NULL
 AND h.request_id=c.request_id AND h.issued_session_id=v_session AND h.challenge_digest=p_digest AND h.expires_at>v_now AND h.confirmed_at IS NULL;
 RETURN FOUND;
END
$fn$;
-- A bound challenge cannot be confirmed through the old fixture path
-- before SMTP transfer is acknowledged. Historical fixture-only unbound
-- challenges remain unmodified; they are not an operational acceptance path.
CREATE FUNCTION control.confirm_bound_recipient_handoff(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,
 p_nonce uuid,p_target uuid,p_credential uuid,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_session uuid; v_now timestamptz:=clock_timestamp();
BEGIN
 IF p_auth IS NULL OR p_auth>v_now OR p_auth<=v_now-interval '5 minutes' THEN RETURN false; END IF;
 SELECT session_id INTO v_session FROM control.resolve_enrollment_approver(p_issuer,p_subject,p_sid,p_org);
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=v_session AND authenticated_at=p_auth) THEN RETURN false; END IF;
 PERFORM 1 FROM control.enrollment_recipient_channels c WHERE c.request_id=p_request AND c.organization_id=p_org
 AND c.issuer=p_issuer AND c.provider_subject=p_target AND c.delivered_at IS NOT NULL FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 RETURN control.confirm_recipient_handoff(p_request,p_org,p_issuer,p_subject,p_sid,p_nonce,p_target,p_credential,p_digest);
END
$fn$;
CREATE FUNCTION control.check_bound_handoff_delivery() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NEW.confirmed_at IS NOT NULL AND OLD.confirmed_at IS NULL
 AND EXISTS(SELECT 1 FROM control.enrollment_recipient_channels c WHERE c.request_id=NEW.request_id AND c.delivered_at IS NULL)
 THEN RAISE EXCEPTION 'Bound recipient delivery is not acknowledged' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER bound_handoff_confirmation_requires_delivery BEFORE UPDATE OF confirmed_at ON control.recipient_handoff_challenges
 FOR EACH ROW EXECUTE FUNCTION control.check_bound_handoff_delivery();
REVOKE ALL ON FUNCTION control.approve_enrollment_recipient_channel(uuid,uuid,text,text,text,timestamptz,text,uuid),
 control.issue_bound_recipient_handoff(uuid,uuid,text,text,text,timestamptz,uuid,uuid,uuid,bytea),
 control.ack_bound_recipient_handoff(uuid,uuid,text,text,text,timestamptz,bytea),
 control.confirm_bound_recipient_handoff(uuid,uuid,text,text,text,timestamptz,uuid,uuid,uuid,bytea),
 control.check_bound_handoff_delivery()
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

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
 AND EXISTS(SELECT 1 FROM control.owner_provider_mfa_observations v WHERE v.account_id=a.id
 AND v.issuer=p_issuer AND v.subject=p_subject AND v.designation_at=a.owner_mfa_required_since
 AND s.authenticated_at>v.observed_at)))
 AND NOT EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=p_issuer)
 AND NOT EXISTS(SELECT 1 FROM control.identity_recovery_cases r WHERE r.issuer=p_issuer AND r.subject=p_subject AND r.completed_at IS NULL)
 FOR SHARE OF b,e,a,s,m,o,g;
END
$fn$;
-- Owner eligibility requires a policy observation for the same designation
-- and a new original authentication after that observation. Existing owner
-- rows without evidence stay denied; no trusted role alone grants access.
CREATE VIEW control.owner_provider_mfa_eligibility AS
 SELECT account_id,issuer,subject,designation_at,observed_at FROM control.owner_provider_mfa_observations;
REVOKE ALL ON TABLE control.owner_provider_mfa_eligibility FROM PUBLIC,platform_session_writer,platform_enrollment_writer;
GRANT SELECT ON TABLE control.owner_provider_mfa_eligibility TO platform_runtime;

CREATE OR REPLACE FUNCTION control.issue_owner_customer_session(p_issuer text,p_subject text,p_sid text,p_org uuid,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM control.owner_provider_mfa_observations e
 JOIN control.identity_accounts a ON a.id=e.account_id
 JOIN control.external_identities x ON x.account_id=a.id AND x.issuer=e.issuer AND x.subject=e.subject
 WHERE a.organization_id=p_org AND a.owner_mfa_required_since=e.designation_at
 AND e.issuer=p_issuer AND e.subject=p_subject AND p_auth>e.observed_at AND a.is_active AND x.is_active)
 THEN RETURN NULL; END IF;
 RETURN control.issue_customer_session_with_assurance(p_issuer,p_subject,p_sid,p_org,p_auth,true);
END
$fn$;

-- Historical owner sessions have no provider-policy evidence. Deny them now
-- and require a new verified policy observation and interactive login.
DO $guard$
DECLARE target record;
BEGIN
 FOR target IN SELECT x.issuer,x.subject FROM control.external_identities x
 JOIN control.identity_accounts a ON a.id=x.account_id
 WHERE a.owner_mfa_required_since IS NOT NULL
 LOOP
  PERFORM control.invalidate_security_subject(target.issuer,target.subject);
 END LOOP;
END
$guard$;

CREATE OR REPLACE FUNCTION control.resolve_verified_local_activation_nonce(
 p_request uuid,p_org uuid,p_issuer text,p_actor_subject text,p_actor_sid text,
 p_target_subject text,p_target_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_actor uuid; v_session uuid; v_now timestamptz;
BEGIN
 -- Keep the target session logout lock and request lock order of 0023.
 IF NOT EXISTS(SELECT 1 FROM control.enrollment_recipient_channels c
 JOIN control.recipient_handoff_challenges h ON h.request_id=c.request_id
 WHERE c.request_id=p_request AND c.organization_id=p_org AND c.issuer=p_issuer
 AND c.provider_subject::text=p_target_subject AND c.delivered_at IS NOT NULL
 AND h.confirmed_at IS NOT NULL AND h.confirmed_at>=c.delivered_at AND h.expires_at>clock_timestamp()) THEN RETURN NULL; END IF;
 v_nonce:=control.resolve_verified_target_nonce(p_request,p_org,p_issuer,p_target_subject,p_target_sid,p_auth);
 IF v_nonce IS NULL THEN RETURN NULL; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN NULL; END IF;
 v_now:=clock_timestamp();
 IF NOT EXISTS(SELECT 1 FROM control.provider_enablements e
 JOIN control.independent_handoff_attestations a ON a.request_id=e.request_id
 JOIN control.verified_target_logins t ON t.request_id=e.request_id
 JOIN control.recipient_password_setups p ON p.request_id=e.request_id
 JOIN control.recipient_handoff_challenges h ON h.request_id=e.request_id
 JOIN control.provider_enrollment_reservations r ON r.request_id=e.request_id
 WHERE e.request_id=p_request AND r.organization_id=p_org AND e.observed_at IS NOT NULL
 AND a.verifier_account_id=v_actor AND a.verifier_session_id=v_session AND e.started_session_id=v_session
 AND t.provider_session_id=p_target_sid COLLATE "C" AND t.authenticated_at=p_auth
 AND t.credential_id=p.provider_credential_id AND t.observed_at<=v_now
 AND p_auth<=v_now AND p_auth>v_now-interval '5 minutes'
 AND h.expires_at>v_now AND r.expires_at>v_now)
 THEN RETURN NULL; END IF;
 RETURN v_nonce;
END
$fn$;

INSERT INTO control.schema_migrations(version,name) VALUES(47,'identity_integration_boundaries');
\endif
COMMIT;
