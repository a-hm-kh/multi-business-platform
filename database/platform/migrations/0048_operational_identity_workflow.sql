-- Integrated enrollment/contact and owner-policy denial boundaries.
-- No public route, automatic gap release or production service credentials.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=48 AND name='operational_identity_workflow') AS already_applied \gset
\if :already_applied
\echo 'Migration 0048 already applied.'
\else
-- A recipient attestation must be backed by the bound mailbox challenge,
-- and the independent reviewer must be the one who approved that channel.
CREATE FUNCTION control.require_bound_independent_handoff() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM control.enrollment_recipient_channels c
 JOIN control.recipient_handoff_challenges h ON h.request_id=c.request_id
 WHERE c.request_id=NEW.request_id AND c.organization_id=NEW.organization_id
 AND c.approved_session_id=NEW.verifier_session_id AND c.delivered_at IS NOT NULL
 AND h.confirmed_at IS NOT NULL AND h.confirmed_at>=c.delivered_at
 AND h.expires_at>clock_timestamp()) THEN
  RAISE EXCEPTION 'Independent attestation requires bound recipient proof' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER independent_handoff_requires_bound_recipient
 BEFORE INSERT ON control.independent_handoff_attestations
 FOR EACH ROW EXECUTE FUNCTION control.require_bound_independent_handoff();
REVOKE ALL ON FUNCTION control.require_bound_independent_handoff() FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- For an account created by the enrollment workflow, the initial recovery
-- contact must be the same independently approved and confirmed mailbox.
-- Historic accounts with no enrollment still use the existing independent
-- scoped administrator + mailbox-possession procedure.
CREATE FUNCTION control.require_enrolled_contact_channel() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF EXISTS(SELECT 1 FROM control.external_identities x
 JOIN control.approved_enrollments a ON a.account_id=x.account_id
 WHERE x.issuer=NEW.issuer AND x.subject=NEW.subject AND a.activated_at IS NOT NULL)
 AND NOT EXISTS(SELECT 1 FROM control.external_identities x
 JOIN control.approved_enrollments a ON a.account_id=x.account_id
 JOIN control.provider_enrollment_reservations r ON r.request_id=a.request_id
 JOIN control.enrollment_recipient_channels c ON c.request_id=r.request_id
 JOIN control.recipient_handoff_challenges h ON h.request_id=c.request_id
 JOIN control.independent_handoff_attestations v ON v.request_id=c.request_id
 WHERE x.issuer=NEW.issuer AND x.subject=NEW.subject AND a.activated_at IS NOT NULL
 AND a.cancelled_at IS NULL AND a.organization_id=c.organization_id
 AND r.issuer=x.issuer AND r.provider_subject::text=x.subject
 AND c.issuer=x.issuer AND c.provider_subject::text=x.subject AND c.email=NEW.email
 AND c.delivered_at IS NOT NULL AND h.confirmed_at>=c.delivered_at
 AND c.approved_session_id=v.verifier_session_id) THEN
  RAISE EXCEPTION 'Initial contact must match the verified enrollment recipient' USING ERRCODE='23514';
 END IF;
 IF EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=NEW.issuer)
 THEN RAISE EXCEPTION 'Issuer identity access quarantined' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER initial_contact_requires_enrolled_channel
 BEFORE INSERT OR UPDATE OF issuer,subject,email ON control.initial_security_contact_candidates
 FOR EACH ROW EXECUTE FUNCTION control.require_enrolled_contact_channel();
REVOKE ALL ON FUNCTION control.require_enrolled_contact_channel() FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Separately scoped administrator resolves an enrolled destination from
-- immutable local proof, never a request field or email-as-identity match.
-- A NULL result is not permission to replace it: the INSERT guard above
-- also protects the legacy provider-profile approval route.
CREATE FUNCTION control.resolve_enrolled_contact_email(p_actor_issuer text,p_actor_subject text,p_actor_sid text,
 p_actor_auth timestamptz,p_issuer text,p_subject text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_email text;
BEGIN
 PERFORM pg_advisory_xact_lock_shared(hashtextextended(p_issuer,52446));
 IF EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=p_issuer)
 OR control.resolve_initial_contact_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_actor_auth,p_issuer,p_subject) IS NULL
 THEN RETURN NULL; END IF;
 SELECT c.email INTO STRICT v_email FROM control.external_identities x
 JOIN control.approved_enrollments a ON a.account_id=x.account_id
 JOIN control.provider_enrollment_reservations r ON r.request_id=a.request_id
 JOIN control.enrollment_recipient_channels c ON c.request_id=r.request_id
 JOIN control.recipient_handoff_challenges h ON h.request_id=c.request_id
 JOIN control.independent_handoff_attestations v ON v.request_id=c.request_id
 WHERE x.issuer=p_issuer AND x.subject=p_subject AND a.activated_at IS NOT NULL AND a.cancelled_at IS NULL
 AND a.organization_id=c.organization_id AND r.issuer=x.issuer AND r.provider_subject::text=x.subject
 AND c.issuer=x.issuer AND c.provider_subject::text=x.subject AND c.delivered_at IS NOT NULL
 AND h.confirmed_at>=c.delivered_at AND c.approved_session_id=v.verifier_session_id;
 RETURN v_email;
 EXCEPTION WHEN no_data_found OR too_many_rows THEN RETURN NULL;
END
$fn$;
REVOKE ALL ON FUNCTION control.resolve_enrolled_contact_email(text,text,text,timestamptz,text,text)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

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
    AND EXISTS(SELECT 1 FROM control.owner_provider_mfa_observations v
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


-- A known owner-provider policy mismatch or an uncertain re-enforcement
-- removes positive local evidence and revokes existing local sessions.
-- The exact already-designated account is resolved under a lock.
CREATE TABLE control.owner_provider_mfa_invalidations (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 account_id uuid NOT NULL REFERENCES control.identity_accounts(id) ON DELETE RESTRICT,
 issuer text COLLATE "C" NOT NULL,
 subject text COLLATE "C" NOT NULL,
 designation_at timestamptz NOT NULL,
 old_observed_at timestamptz NOT NULL,
 invalidated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 reason text NOT NULL CHECK(reason IN ('policy_reenforcement','policy_drift_or_unavailable'))
);
REVOKE ALL ON TABLE control.owner_provider_mfa_invalidations FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
CREATE FUNCTION control.invalidate_owner_provider_mfa_observation(p_org uuid,p_account uuid,p_issuer text,
 p_subject text,p_designation timestamptz,p_reason text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE prior control.owner_provider_mfa_observations%ROWTYPE;
BEGIN
 IF p_reason IS NULL OR p_reason NOT IN ('policy_reenforcement','policy_drift_or_unavailable') THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended(p_issuer,52446));
 PERFORM 1 FROM control.identity_accounts a JOIN control.external_identities e ON e.account_id=a.id
 WHERE a.id=p_account AND a.organization_id=p_org AND a.owner_mfa_required_since=p_designation
 AND e.issuer=p_issuer AND e.subject=p_subject FOR UPDATE OF a;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO prior FROM control.owner_provider_mfa_observations WHERE account_id=p_account FOR UPDATE;
 IF NOT FOUND THEN RETURN true; END IF;
 IF prior.issuer<>p_issuer OR prior.subject<>p_subject OR prior.designation_at<>p_designation THEN RETURN false; END IF;
 DELETE FROM control.owner_provider_mfa_observations WHERE account_id=p_account;
 INSERT INTO control.owner_provider_mfa_invalidations(account_id,issuer,subject,designation_at,old_observed_at,reason)
 VALUES(p_account,p_issuer,p_subject,p_designation,prior.observed_at,p_reason);
 PERFORM control.invalidate_security_subject(p_issuer,p_subject);
 RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION control.invalidate_owner_provider_mfa_observation(uuid,uuid,text,text,timestamptz,text)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Alternate trusted binding writers cannot bypass owner policy evidence.
CREATE FUNCTION control.require_owner_policy_on_binding() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 PERFORM 1 FROM control.identity_accounts a JOIN control.customer_sessions s ON s.account_id=a.id
 WHERE a.id=NEW.account_id AND s.id=NEW.session_id AND a.owner_mfa_required_since IS NOT NULL FOR SHARE OF a;
 IF FOUND AND NOT EXISTS(SELECT 1 FROM control.owner_provider_mfa_observations v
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
CREATE TRIGGER owner_binding_requires_provider_policy BEFORE INSERT ON control.customer_session_bindings
 FOR EACH ROW EXECUTE FUNCTION control.require_owner_policy_on_binding();
REVOKE ALL ON FUNCTION control.require_owner_policy_on_binding() FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

INSERT INTO control.schema_migrations(version,name) VALUES(48,'operational_identity_workflow');
\endif
COMMIT;
