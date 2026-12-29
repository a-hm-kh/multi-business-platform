-- Privileged business operators require live signed MFA for session issuance.
-- Grants remain authoritative and scoped; no new grant or owner bypass.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=51 AND name='scoped_operator_session') AS already_applied \gset
\if :already_applied
\echo 'Migration 0051 already applied.'
\else
CREATE FUNCTION control.issue_scoped_operator_customer_session(p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_account uuid;
BEGIN
 IF p_org IS NULL OR p_issuer IS NULL OR p_issuer !~ '/realms/business$' OR p_subject IS NULL OR p_sid IS NULL OR p_auth IS NULL
 OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR char_length(p_sid) NOT BETWEEN 1 AND 512 THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended(p_issuer,52446));
 IF EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines q WHERE q.issuer=p_issuer) THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52401));
 SELECT i.id INTO STRICT v_account FROM control.external_identities x
 JOIN control.identity_accounts i ON i.id=x.account_id
 JOIN control.organization_memberships m ON m.account_id=i.id AND m.organization_id=i.organization_id
 JOIN control.approved_enrollments a ON a.account_id=i.id AND a.organization_id=i.organization_id
 JOIN control.provider_enrollment_reservations r ON r.approval_request_id=a.request_id
 WHERE x.issuer=p_issuer AND x.subject=p_subject AND i.organization_id=p_org
 AND i.is_active AND m.is_active AND x.is_active AND i.owner_mfa_required_since IS NULL
 AND a.activated_at IS NOT NULL AND a.cancelled_at IS NULL
 AND r.issuer=x.issuer AND r.provider_subject::text=x.subject
 FOR SHARE OF i,m,x,a,r;
 -- Lock every matching explicit grant that exists; a concurrent grant
 -- removal cannot make this transaction authorize a new privileged session.
 PERFORM 1 FROM control.account_manager_grants WHERE account_id=v_account AND organization_id=p_org FOR SHARE;
 IF NOT FOUND THEN
  PERFORM 1 FROM control.enrollment_approver_grants WHERE account_id=v_account AND organization_id=p_org FOR SHARE;
  IF NOT FOUND THEN
   PERFORM 1 FROM control.enrollment_activator_grants WHERE account_id=v_account AND organization_id=p_org FOR SHARE;
   IF NOT FOUND THEN
    PERFORM 1 FROM control.enrollment_handoff_verifier_grants WHERE account_id=v_account AND organization_id=p_org FOR SHARE;
    IF NOT FOUND THEN RETURN NULL; END IF;
   END IF;
  END IF;
 END IF;
 -- The dedicated server has verified signed MFA and exact original auth.
 -- owner_mfa_verified remains false because this is not an owner account.
 RETURN control.issue_customer_session_with_assurance(p_issuer,p_subject,p_sid,p_org,p_auth,false);
 EXCEPTION WHEN no_data_found OR too_many_rows THEN RETURN NULL;
END
$fn$;
REVOKE ALL ON FUNCTION control.issue_scoped_operator_customer_session(uuid,text,text,text,timestamptz)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(51,'scoped_operator_session');
\endif
COMMIT;
