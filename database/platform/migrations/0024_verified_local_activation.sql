-- Phase 1B: atomic first local activation after independent live actor and target checks.
-- Development-only capability; the historical login receipt is not authorization.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=24 AND name='verified_local_activation') AS already_applied \gset
\if :already_applied
\echo 'Migration 0024 already applied.'
\else
CREATE FUNCTION control.resolve_verified_local_activation_nonce(
 p_request uuid,p_org uuid,p_issuer text,p_actor_subject text,p_actor_sid text,
 p_target_subject text,p_target_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_actor uuid; v_session uuid; v_now timestamptz;
BEGIN
 -- Keep the target session logout lock and request lock order of 0023.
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

CREATE FUNCTION control.activate_verified_provider_enrollment(
 p_request uuid,p_org uuid,p_issuer text,p_actor_subject text,p_actor_sid text,
 p_target_subject text,p_target_sid text,p_auth timestamptz,p_nonce uuid,p_credential uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_actor uuid; v_session uuid; v_row control.approved_enrollments%ROWTYPE; v_now timestamptz;
BEGIN
 IF p_nonce IS NULL OR p_credential IS NULL THEN RETURN false; END IF;
 v_nonce:=control.resolve_verified_local_activation_nonce(p_request,p_org,p_issuer,p_actor_subject,p_actor_sid,p_target_subject,p_target_sid,p_auth);
 IF v_nonce IS NULL OR v_nonce<>p_nonce THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_issuer,p_actor_subject,p_actor_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO v_row FROM control.approved_enrollments WHERE request_id=p_request AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND OR v_row.activated_at IS NOT NULL OR v_row.cancelled_at IS NOT NULL
 OR v_row.issuer IS DISTINCT FROM p_issuer COLLATE "C" OR v_row.subject IS DISTINCT FROM p_target_subject COLLATE "C"
 THEN RETURN false; END IF;
 -- Upgrade the pristine-target locks before the mutation. Do not adopt an
 -- existing active identity or revive a suspended/revoked account on retry.
 PERFORM 1 FROM control.identity_accounts i JOIN control.organization_memberships m
 ON m.account_id=i.id AND m.organization_id=i.organization_id
 JOIN control.external_identities x ON x.account_id=i.id
 WHERE i.id=v_row.account_id AND i.organization_id=p_org
 AND NOT i.is_active AND NOT m.is_active AND NOT x.is_active
 AND x.issuer=v_row.issuer AND x.subject=v_row.subject FOR UPDATE OF i,m,x;
 IF NOT FOUND THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 IF v_now>=v_row.expires_at OR p_auth>v_now OR p_auth<=v_now-interval '5 minutes'
 OR NOT EXISTS(SELECT 1 FROM control.verified_target_logins t
 JOIN control.recipient_handoff_challenges h ON h.request_id=t.request_id
 WHERE t.request_id=p_request AND t.provider_session_id=p_target_sid COLLATE "C"
 AND t.authenticated_at=p_auth AND t.credential_id=p_credential AND h.expires_at>v_now)
 OR EXISTS(SELECT 1 FROM control.customer_sessions WHERE account_id=v_row.account_id)
 OR EXISTS(SELECT 1 FROM control.account_state_audit WHERE account_id=v_row.account_id)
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
REVOKE ALL ON FUNCTION control.resolve_verified_local_activation_nonce(uuid,uuid,text,text,text,text,text,timestamptz),
 control.activate_verified_provider_enrollment(uuid,uuid,text,text,text,text,text,timestamptz,uuid,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (24,'verified_local_activation');
\endif
COMMIT;
