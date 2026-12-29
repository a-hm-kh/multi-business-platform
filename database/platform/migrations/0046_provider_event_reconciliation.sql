-- A reported history gap is a denial, never a successful scan.
-- No automatic release or purge; independently verified reconciliation required.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=46 AND name='provider_event_reconciliation') AS already_applied \gset
\if :already_applied
\echo 'Migration 0046 already applied.'
\else
ALTER TABLE control.identity_security_audit DROP CONSTRAINT identity_security_audit_kind_check;
ALTER TABLE control.identity_security_audit ADD CONSTRAINT identity_security_audit_kind_check
 CHECK(kind IN ('recovery_started','recovery_completed','password_changed','recovery_contact_changed','provider_account_changed'));
ALTER TABLE control.provider_security_event_receipts DROP CONSTRAINT provider_security_event_receipts_kind_check;
ALTER TABLE control.provider_security_event_receipts ADD CONSTRAINT provider_security_event_receipts_kind_check
 CHECK(kind IN ('password_changed','recovery_contact_changed','provider_account_changed'));
CREATE TABLE control.provider_event_gap_quarantines (
 issuer text COLLATE "C" PRIMARY KEY CHECK(char_length(issuer) BETWEEN 1 AND 512 AND issuer ~ '/realms/(business|platform-admin)$'),
 evidence_id uuid UNIQUE NOT NULL CHECK(evidence_id<>'00000000-0000-0000-0000-000000000000'),
 reason text NOT NULL CHECK(reason IN ('overflow','history_lost','unverifiable_history','restore_gap')),
 quarantined_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON TABLE control.provider_event_gap_quarantines FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.quarantine_provider_event_gap(p_issuer text,p_evidence uuid,p_reason text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE old_row control.provider_event_gap_quarantines%ROWTYPE; v_subject text;
BEGIN
 IF p_issuer IS NULL OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR p_issuer !~ '/realms/(business|platform-admin)$'
 OR p_evidence IS NULL OR p_evidence='00000000-0000-0000-0000-000000000000'
 OR p_reason IS NULL OR p_reason NOT IN ('overflow','history_lost','unverifiable_history','restore_gap') THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_issuer,52446));
 SELECT * INTO old_row FROM control.provider_event_gap_quarantines WHERE issuer=p_issuer;
 IF FOUND THEN RETURN old_row.evidence_id=p_evidence AND old_row.reason=p_reason; END IF;
 INSERT INTO control.provider_event_gap_quarantines(issuer,evidence_id,reason)
 VALUES(p_issuer,p_evidence,p_reason) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false; END IF;
 IF p_issuer ~ '/realms/business$' THEN
  FOR v_subject IN SELECT e.subject FROM control.external_identities e WHERE e.issuer=p_issuer ORDER BY e.subject LOOP
   PERFORM control.invalidate_security_subject(p_issuer,v_subject);
  END LOOP;
 ELSE
  FOR v_subject IN SELECT g.subject FROM control.platform_administrator_grants g WHERE g.issuer=p_issuer ORDER BY g.subject LOOP
   PERFORM control.invalidate_security_subject(p_issuer,v_subject);
  END LOOP;
 END IF;
 RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION control.quarantine_provider_event_gap(text,uuid,text) FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Temporal candidates only, not verified cause; no suppression of revocation.
CREATE VIEW control.provider_event_recovery_candidates AS
 SELECT e.issuer,e.event_id,e.subject,r.id AS recovery_id
 FROM control.provider_security_event_receipts e JOIN control.identity_recovery_cases r
 ON r.issuer=e.issuer AND r.subject=e.subject
 WHERE e.kind='password_changed' AND r.completed_at IS NOT NULL AND r.credential_observed_created_at IS NOT NULL
 AND e.provider_occurred_at>=r.dispatch_started_at AND e.provider_occurred_at<=r.completion_auth;
REVOKE ALL ON TABLE control.provider_event_recovery_candidates FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE OR REPLACE FUNCTION control.apply_verified_identity_security_event(p_issuer text,p_subject text,p_event text,p_kind text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_old text; v_email text;
BEGIN
 IF p_event IS NULL OR char_length(p_event) NOT BETWEEN 1 AND 512 OR btrim(p_event)=''
 OR p_kind IS NULL OR p_kind NOT IN ('password_changed','recovery_contact_changed','provider_account_changed') THEN RETURN false; END IF;
 PERFORM 1 FROM control.lock_security_subject(p_issuer,p_subject);
 IF NOT FOUND THEN RETURN false; END IF;
 -- Serialize event ID across distinct subjects as well as subject changes.
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_event,p_kind)::text,52435));
 SELECT subject INTO v_old FROM control.identity_security_audit WHERE issuer=p_issuer AND source_id=p_event AND kind=p_kind;
 IF FOUND THEN RETURN v_old=p_subject COLLATE "C"; END IF;
 SELECT email INTO v_email FROM control.identity_security_contacts WHERE issuer=p_issuer AND subject=p_subject;
 PERFORM control.invalidate_security_subject(p_issuer,p_subject);
 RETURN control.append_security_notice(p_issuer,p_subject,p_event,p_kind,v_email);
END
$fn$;

CREATE OR REPLACE FUNCTION control.receive_provider_security_event(p_issuer text,p_event text,p_subject text,p_kind text,p_occurred timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_receipt control.provider_security_event_receipts%ROWTYPE; v_audit uuid; v_source text;
BEGIN
 IF p_issuer IS NULL OR p_issuer !~ '/realms/(business|platform-admin)$' OR char_length(p_issuer)>512
 OR p_event IS NULL OR char_length(p_event) NOT BETWEEN 1 AND 512 OR p_event !~ '^[A-Za-z0-9_-]+$'
 OR p_subject IS NULL OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject)=''
 OR p_kind IS NULL OR p_kind NOT IN ('password_changed','recovery_contact_changed','provider_account_changed')
 OR p_occurred IS NULL OR NOT isfinite(p_occurred) OR p_occurred<=timestamptz '1970-01-01 00:00:00+00'
 OR p_occurred>clock_timestamp() THEN RETURN false; END IF;
 -- Lock the account first, in the same order as the existing event and
 -- recovery functions. A conflicting event ID must not revoke another subject.
 -- Previously received events remain idempotent even after suspension.
 SELECT * INTO v_receipt FROM control.provider_security_event_receipts WHERE issuer=p_issuer AND event_id=p_event;
 IF FOUND THEN RETURN v_receipt.subject=p_subject AND v_receipt.kind=p_kind AND v_receipt.provider_occurred_at=p_occurred; END IF;
 PERFORM 1 FROM control.lock_security_subject(p_issuer,p_subject);
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_event)::text,52445));
 SELECT * INTO v_receipt FROM control.provider_security_event_receipts WHERE issuer=p_issuer AND event_id=p_event;
 IF FOUND THEN RETURN v_receipt.subject=p_subject AND v_receipt.kind=p_kind AND v_receipt.provider_occurred_at=p_occurred; END IF;
 -- Namespace provider IDs away from existing recovery and internal event IDs.
 -- Hash fixed-length encoding to preserve the existing source ID bound.
 v_source:='provider-event:'||encode(sha256(convert_to(p_event,'UTF8')),'hex');
 IF NOT control.apply_verified_identity_security_event(p_issuer,p_subject,v_source,p_kind) THEN RETURN false; END IF;
 SELECT id INTO v_audit FROM control.identity_security_audit
 WHERE issuer=p_issuer AND subject=p_subject AND source_id=v_source AND kind=p_kind;
 IF NOT FOUND THEN RAISE EXCEPTION 'Provider event audit missing'; END IF;
 INSERT INTO control.provider_security_event_receipts(issuer,event_id,subject,kind,provider_occurred_at,audit_id)
 VALUES(p_issuer,p_event,p_subject,p_kind,p_occurred,v_audit);
 RETURN true;
END
$fn$;

CREATE OR REPLACE FUNCTION control.issue_customer_session_with_assurance(p_issuer text,p_subject text,p_sid text,p_org uuid,p_auth timestamptz,p_owner_mfa boolean)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_owner_since timestamptz; v_security_since timestamptz; v_account uuid; v_session uuid; v_org uuid; v_row control.customer_sessions%ROWTYPE; v_now timestamptz;
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_org IS NULL OR p_auth IS NULL
 OR p_org='00000000-0000-0000-0000-000000000000'
 OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR btrim(p_issuer)=''
 OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject)=''
 OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)='' THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended(p_issuer,52446));
 IF EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=p_issuer) THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52401));
 IF EXISTS(SELECT 1 FROM control.provider_session_logout_barriers
 WHERE issuer=p_issuer AND subject=p_subject AND provider_session_id=p_sid) THEN RETURN NULL; END IF;
 SELECT a.id,a.owner_mfa_required_since,a.credential_reauthenticate_after INTO v_account,v_owner_since,v_security_since FROM control.external_identities e
 JOIN control.identity_accounts a ON a.id=e.account_id
 JOIN control.organization_memberships m ON m.account_id=a.id AND m.organization_id=p_org
 JOIN control.organizations o ON o.id=m.organization_id
 WHERE e.issuer=p_issuer AND e.subject=p_subject AND e.is_active AND a.is_active
 AND m.is_active AND a.organization_id=p_org AND o.status='active' FOR SHARE OF e,a,m,o;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF (v_security_since IS NOT NULL AND p_auth<=v_security_since)
 OR EXISTS(SELECT 1 FROM control.identity_recovery_cases WHERE issuer=p_issuer AND subject=p_subject AND completed_at IS NULL)
 THEN RETURN NULL; END IF;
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

CREATE OR REPLACE FUNCTION control.issue_ordinary_customer_session(p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_account uuid;
BEGIN
 IF p_org IS NULL OR p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL
 OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR btrim(p_issuer)=''
 OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject)=''
 OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)='' THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended(p_issuer,52446));
 IF EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=p_issuer) THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52401));
 SELECT i.id INTO v_account FROM control.external_identities x
 JOIN control.identity_accounts i ON i.id=x.account_id
 JOIN control.organization_memberships m ON m.account_id=i.id AND m.organization_id=i.organization_id
 JOIN control.approved_enrollments a ON a.account_id=i.id AND a.organization_id=i.organization_id
 JOIN control.provider_enrollment_reservations r ON r.approval_request_id=a.request_id
 WHERE x.issuer=p_issuer AND x.subject=p_subject AND i.organization_id=p_org
 AND i.is_active AND m.is_active AND x.is_active AND a.activated_at IS NOT NULL AND a.cancelled_at IS NULL
 AND r.issuer=x.issuer AND r.provider_subject::text=x.subject
 FOR SHARE OF i,m,x,a,r;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF EXISTS(SELECT 1 FROM control.account_manager_grants WHERE account_id=v_account AND organization_id=p_org)
 OR EXISTS(SELECT 1 FROM control.enrollment_approver_grants WHERE account_id=v_account AND organization_id=p_org)
 OR EXISTS(SELECT 1 FROM control.enrollment_activator_grants WHERE account_id=v_account AND organization_id=p_org)
 OR EXISTS(SELECT 1 FROM control.enrollment_handoff_verifier_grants WHERE account_id=v_account AND organization_id=p_org)
 THEN RETURN NULL; END IF;
 RETURN control.issue_customer_session(p_issuer,p_subject,p_sid,p_org,p_auth);
END
$fn$;

CREATE OR REPLACE FUNCTION control.issue_platform_administrator_session(p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_grant uuid; v_barrier timestamptz; v_security_since timestamptz; v_row control.platform_administrator_sessions%ROWTYPE; v_now timestamptz; v_id uuid;
BEGIN
 IF p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL OR p_auth IS NULL
 OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)='' THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended(p_issuer,52446));
 IF EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=p_issuer) THEN RETURN NULL; END IF;
 -- Serialize with signed provider logout even when no grant/session exists.
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52431));
 IF EXISTS(SELECT 1 FROM control.platform_administrator_logout_barriers
 WHERE issuer=p_issuer AND subject=p_subject AND provider_session_id=p_sid) THEN RETURN NULL; END IF;
 -- One grant lock also serializes issue, disable and self-revocation.
 SELECT id, reauthenticate_after,credential_reauthenticate_after INTO v_grant,v_barrier,v_security_since FROM control.platform_administrator_grants
 WHERE issuer=p_issuer AND subject=p_subject AND is_active FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF (v_security_since IS NOT NULL AND p_auth<=v_security_since)
 OR EXISTS(SELECT 1 FROM control.identity_recovery_cases WHERE issuer=p_issuer AND subject=p_subject AND completed_at IS NULL)
 THEN RETURN NULL; END IF;
 SELECT * INTO v_row FROM control.platform_administrator_sessions
 WHERE grant_id=v_grant AND provider_session_id=p_sid FOR UPDATE;
 v_now:=clock_timestamp();
 IF (v_barrier IS NOT NULL AND p_auth<=v_barrier) OR p_auth<=timestamptz '1970-01-01 00:00:00+00' OR p_auth>v_now OR p_auth<=v_now-interval '12 hours' THEN RETURN NULL; END IF;
 IF FOUND THEN
  IF v_row.authenticated_at=p_auth AND v_row.revoked_at IS NULL AND v_row.expires_at>v_now THEN RETURN v_row.id; END IF;
  RETURN NULL;
 END IF;
 INSERT INTO control.platform_administrator_sessions(grant_id,provider_session_id,authenticated_at,issued_at,expires_at)
 VALUES(v_grant,p_sid,p_auth,v_now,p_auth+interval '12 hours') RETURNING id INTO v_id;
 INSERT INTO control.platform_administrator_session_audit(session_id,event_type,occurred_at) VALUES(v_id,'issued',v_now);
 RETURN v_id;
END
$fn$;

CREATE OR REPLACE FUNCTION control.resolve_platform_administrator_session(p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT s.id FROM control.platform_administrator_sessions s
 JOIN control.platform_administrator_grants g ON g.id=s.grant_id
 WHERE g.issuer=p_issuer AND g.subject=p_subject AND g.is_active AND s.provider_session_id=p_sid
 AND NOT EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=p_issuer)
 AND NOT EXISTS(SELECT 1 FROM control.platform_administrator_logout_barriers b
 WHERE b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid)
 AND (g.reauthenticate_after IS NULL OR p_auth>g.reauthenticate_after)
 AND (g.credential_reauthenticate_after IS NULL OR p_auth>g.credential_reauthenticate_after)
 AND NOT EXISTS(SELECT 1 FROM control.identity_recovery_cases r WHERE r.issuer=p_issuer AND r.subject=p_subject AND r.completed_at IS NULL)
 AND s.authenticated_at=p_auth AND s.issued_at<=clock_timestamp()
 AND p_auth<=clock_timestamp() AND p_auth>clock_timestamp()-interval '12 hours'
 AND s.expires_at>clock_timestamp() AND s.revoked_at IS NULL
$fn$;
INSERT INTO control.schema_migrations(version,name) VALUES(46,'provider_event_reconciliation');
\endif
COMMIT;
