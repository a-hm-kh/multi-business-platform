-- Controlled first activation; no public endpoint or provider provisioning.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=13 AND name='controlled_enrollment_activation') AS already_applied \gset
\if :already_applied
\echo 'Migration 0013 already applied.'
\else
CREATE TABLE control.enrollment_activator_grants (
 account_id uuid NOT NULL,
 organization_id uuid NOT NULL,
 granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(account_id,organization_id),
 FOREIGN KEY(account_id,organization_id) REFERENCES control.organization_memberships(account_id,organization_id) ON DELETE RESTRICT
);
ALTER TABLE control.approved_enrollments
 ADD COLUMN activated_at timestamptz,
 ADD COLUMN activated_by uuid,
 ADD COLUMN activated_session_id uuid REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 ADD CONSTRAINT fk_enrollment_activation_actor FOREIGN KEY (activated_by,organization_id)
 REFERENCES control.identity_accounts(id,organization_id) ON DELETE RESTRICT,
 ADD CONSTRAINT ck_enrollment_activation CHECK (
 (activated_at IS NULL AND activated_by IS NULL AND activated_session_id IS NULL) OR
 (activated_at IS NOT NULL AND activated_by IS NOT NULL AND activated_session_id IS NOT NULL
 AND staged_at IS NOT NULL AND approved_session_id IS NOT NULL AND cancelled_at IS NULL
 AND activated_at>=staged_at AND activated_at<expires_at));
REVOKE ALL ON TABLE control.enrollment_activator_grants FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Trusted server must verify recent MFA, provider liveness and target provisioning
-- before invoking this internal capability. The SQL independently enforces local
-- actor eligibility, both grants, request scope and first activation only.
CREATE FUNCTION control.activate_customer_enrollment(p_request uuid,p_org uuid,p_actor_issuer text,p_actor_subject text,p_actor_sid text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_row control.approved_enrollments%ROWTYPE; v_actor uuid; v_session uuid; v_now timestamptz;
 v_account_active boolean; v_member_active boolean; v_link_active boolean;
BEGIN
 PERFORM 1 FROM control.organizations WHERE id=p_org AND status='active' FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_actor_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM 1 FROM control.enrollment_activator_grants WHERE account_id=v_actor AND organization_id=p_org FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO v_row FROM control.approved_enrollments WHERE request_id=p_request AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND OR v_row.staged_at IS NULL OR v_row.approved_session_id IS NULL OR v_row.cancelled_at IS NOT NULL
 OR v_row.target_issuer IS DISTINCT FROM v_row.issuer OR v_row.target_subject IS DISTINCT FROM v_row.subject
 OR v_row.target_issuer IS NULL OR v_row.target_subject IS NULL THEN RETURN false; END IF;
 IF NOT control.can_approve_enrollment(v_row.approved_by,p_org) THEN RETURN false; END IF;
 -- Lock the exact account, membership and mapping. No existing identity adoption.
 SELECT is_active INTO v_account_active FROM control.identity_accounts
 WHERE id=v_row.account_id AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT is_active INTO v_member_active FROM control.organization_memberships
 WHERE account_id=v_row.account_id AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT is_active INTO v_link_active FROM control.external_identities
 WHERE account_id=v_row.account_id AND issuer=v_row.issuer AND subject=v_row.subject FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 IF EXISTS (SELECT 1 FROM control.external_identities WHERE account_id=v_row.account_id
 AND (issuer<>v_row.issuer OR subject<>v_row.subject)) THEN RETURN false; END IF;
 -- An exact retry is read-only and cannot reactivate a suspended account.
 IF v_row.activated_at IS NOT NULL THEN
  RETURN v_row.activated_by=v_actor AND v_account_active AND v_member_active AND v_link_active;
 END IF;
 v_now:=clock_timestamp();
 IF v_row.expires_at<=v_now OR v_account_active OR v_member_active OR v_link_active
 OR EXISTS (SELECT 1 FROM control.customer_sessions WHERE account_id=v_row.account_id)
 OR EXISTS (SELECT 1 FROM control.account_state_audit WHERE account_id=v_row.account_id)
 THEN RETURN false; END IF;
 UPDATE control.external_identities SET is_active=true
 WHERE account_id=v_row.account_id AND issuer=v_row.issuer AND subject=v_row.subject;
 UPDATE control.organization_memberships SET is_active=true WHERE account_id=v_row.account_id AND organization_id=p_org;
 UPDATE control.identity_accounts SET is_active=true WHERE id=v_row.account_id AND organization_id=p_org;
 UPDATE control.approved_enrollments SET activated_at=v_now,activated_by=v_actor,activated_session_id=v_session
 WHERE request_id=p_request;
 RETURN true;
END
$fn$;
-- No login or shared writer receives this permission. A disposable test role
-- exercises EXECUTE only. Production provisioning is a separate acceptance gate.
REVOKE ALL ON FUNCTION control.activate_customer_enrollment(uuid,uuid,text,text,text)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (13,'controlled_enrollment_activation');
\endif
COMMIT;
