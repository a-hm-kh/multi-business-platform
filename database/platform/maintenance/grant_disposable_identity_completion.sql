-- Explicit disposable development database provisioning only.
-- Run as the migration owner AFTER 0047–0060, in the intended throwaway
-- platform_control database, with -v confirm_disposable=1.
-- The operator first creates distinct least-privilege LOGIN roles with
-- random externally managed passwords; no credentials or real scope grants
-- are stored here. This script never creates a login or assigns a person.
\set ON_ERROR_STOP on
\if :{?confirm_disposable}
SELECT :'confirm_disposable'='1' AS confirmed \gset
\else
\set confirmed false
\endif
\if :confirmed
BEGIN;
DO $role$
DECLARE name text;
BEGIN
 IF current_database()<>'platform_control' THEN RAISE EXCEPTION 'Wrong disposable control database'; END IF;
 FOREACH name IN ARRAY ARRAY[
 'platform_owner_designation_runtime','platform_owner_mfa_policy_runtime',
 'platform_customer_session_controls_runtime','platform_customer_reconciliation_runtime',
 'platform_bound_handoff_runtime','platform_contact_approval_runtime','platform_security_gap_runtime','platform_recipient_owned_setup_runtime','platform_credential_setup_runtime','platform_local_activation_runtime','platform_recovery_dispatch_runtime','platform_provider_recovery_guard_runtime','platform_journal_mirror_runtime','platform_journal_access_runtime','platform_journal_bootstrap_runtime','platform_journal_review_runtime','platform_journal_release_runtime','platform_exact_restore_barrier_runtime']
 LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=name AND rolcanlogin AND NOT rolsuper
   AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolinherit AND NOT rolreplication AND NOT rolbypassrls)
   OR EXISTS(SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member OR r.oid=m.roleid WHERE r.rolname=name)
   THEN RAISE EXCEPTION 'Missing or unsafe disposable capability role'; END IF;
 END LOOP;
END
$role$;
GRANT USAGE ON SCHEMA control TO platform_owner_designation_runtime,platform_owner_mfa_policy_runtime,
 platform_customer_session_controls_runtime,platform_customer_reconciliation_runtime,platform_bound_handoff_runtime,
 platform_contact_approval_runtime,platform_security_gap_runtime,platform_recipient_owned_setup_runtime,
 platform_credential_setup_runtime,platform_local_activation_runtime,platform_recovery_dispatch_runtime,platform_provider_recovery_guard_runtime,
 platform_journal_mirror_runtime,platform_journal_access_runtime,platform_journal_bootstrap_runtime,
 platform_journal_review_runtime,platform_journal_release_runtime,platform_exact_restore_barrier_runtime;
GRANT EXECUTE ON FUNCTION control.designate_owner_authentication(uuid,uuid,uuid,text,text,text,text,timestamptz)
 TO platform_owner_designation_runtime;
GRANT EXECUTE ON FUNCTION control.resolve_owner_provider_mfa_target(uuid,uuid,text),
 control.record_owner_provider_mfa_observation(uuid,uuid,text,text,timestamptz,uuid),
 control.invalidate_owner_provider_mfa_observation(uuid,uuid,text,text,timestamptz,text),
 control.matches_owner_provider_mfa_observation(uuid,uuid,text,text,timestamptz,uuid)
 TO platform_owner_mfa_policy_runtime;
GRANT EXECUTE ON FUNCTION control.list_owner_sessions(uuid,text,text,text,timestamptz),
 control.revoke_owner_session(uuid,text,text,text,timestamptz,uuid),
 control.logout_own_customer_session(text,text,text,uuid,timestamptz),
 control.issue_scoped_operator_customer_session(uuid,text,text,text,timestamptz)
 TO platform_customer_session_controls_runtime;
GRANT EXECUTE ON FUNCTION control.claim_customer_revocation(text),
 control.observe_customer_provider_absence(uuid,uuid,text,text,text)
 TO platform_customer_reconciliation_runtime;
GRANT EXECUTE ON FUNCTION control.approve_enrollment_recipient_channel(uuid,uuid,text,text,text,timestamptz,text,uuid),
 control.resolve_recipient_handoff_nonce(uuid,uuid,text,text,text),
 control.issue_bound_recipient_handoff(uuid,uuid,text,text,text,timestamptz,uuid,uuid,uuid,bytea),
 control.ack_bound_recipient_handoff(uuid,uuid,text,text,text,timestamptz,bytea),
 control.confirm_bound_recipient_handoff(uuid,uuid,text,text,text,timestamptz,uuid,uuid,uuid,bytea)
 TO platform_bound_handoff_runtime;
GRANT EXECUTE ON FUNCTION control.resolve_enrolled_contact_email(text,text,text,timestamptz,text,text)
 TO platform_contact_approval_runtime;
GRANT EXECUTE ON FUNCTION control.ensure_provider_event_gap(text,text),
 control.quarantine_provider_event_gap(text,uuid,text)
 TO platform_security_gap_runtime;
GRANT EXECUTE ON FUNCTION control.issue_recipient_owned_setup(uuid,uuid,text,text,text,timestamptz,bytea),
 control.ack_recipient_owned_setup(uuid,uuid,text,text,text,timestamptz,bytea),
 control.claim_recipient_owned_setup(uuid,uuid,text,text,text,timestamptz,bytea)
 TO platform_recipient_owned_setup_runtime;
REVOKE EXECUTE ON FUNCTION control.observe_provider_enablement(uuid,uuid,text,text,text,uuid,uuid,uuid) FROM platform_credential_setup_runtime;
REVOKE EXECUTE ON FUNCTION control.activate_verified_provider_enrollment(uuid,uuid,text,text,text,text,text,timestamptz,uuid,uuid) FROM platform_local_activation_runtime;
GRANT EXECUTE ON FUNCTION control.resolve_recipient_enablement_email(uuid,uuid,text,text,text,timestamptz),
 control.observe_bound_provider_enablement(uuid,uuid,text,text,text,timestamptz,uuid,uuid,uuid,text)
 TO platform_credential_setup_runtime;
GRANT EXECUTE ON FUNCTION control.resolve_verified_local_activation_email(uuid,uuid,text,text,text,text,text,timestamptz),
 control.activate_bound_provider_enrollment(uuid,uuid,text,text,text,text,text,timestamptz,uuid,uuid,text)
 TO platform_local_activation_runtime;
GRANT EXECUTE ON FUNCTION control.issue_provider_recovery_delivery(uuid,text,bytea),
 control.reconcile_provider_recovery_delivery(text) TO platform_recovery_dispatch_runtime;
GRANT EXECUTE ON FUNCTION control.consume_provider_recovery_delivery(uuid,text,bytea),
 control.ack_provider_recovery_delivery(uuid,text,bytea) TO platform_provider_recovery_guard_runtime;
GRANT EXECUTE ON FUNCTION control.read_provider_journal_checkpoint(text),
 control.mirror_provider_journal_entry(text,uuid,bigint,uuid,uuid,text,text,timestamptz),
 control.observe_provider_journal_head(text,uuid,bigint,uuid),control.record_journal_continuity_fault(text)
 TO platform_journal_mirror_runtime;
GRANT EXECUTE ON FUNCTION control.provider_journal_access_ready(text,uuid,bigint,uuid),
 control.read_provider_journal_checkpoint(text)
 TO platform_journal_access_runtime;
GRANT EXECUTE ON FUNCTION control.register_provider_journal(text,uuid) TO platform_journal_bootstrap_runtime;
GRANT EXECUTE ON FUNCTION control.read_journal_review_state(text) TO platform_journal_review_runtime,platform_journal_release_runtime;
GRANT EXECUTE ON FUNCTION control.propose_provider_journal_release(uuid,uuid,text,uuid,bigint,uuid,bytea) TO platform_journal_review_runtime;
GRANT EXECUTE ON FUNCTION control.release_reviewed_provider_journal(uuid,text,uuid,bigint,uuid,bytea) TO platform_journal_release_runtime;
GRANT EXECUTE ON FUNCTION control.record_owner_policy_audit(uuid,uuid,text,text,timestamptz,uuid),
 control.list_due_owner_policy_audits(text) TO platform_owner_mfa_policy_runtime;
GRANT EXECUTE ON FUNCTION control.read_exact_restore_release_marker() TO platform_journal_access_runtime,platform_journal_mirror_runtime,platform_exact_restore_barrier_runtime;
GRANT EXECUTE ON FUNCTION control.prepare_exact_restore_release(uuid,uuid,bytea,uuid,text,uuid,bigint,uuid,text,uuid,bigint,uuid)
 TO platform_exact_restore_barrier_runtime;
GRANT EXECUTE ON FUNCTION control.read_security_revision_head(),control.read_security_revision_anchor(bigint),control.read_security_revisions(bigint)
 TO platform_journal_access_runtime;
COMMIT;
\else
\echo 'Explicit disposable confirmation is required.'
SELECT 1/0;
\endif
