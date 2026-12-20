-- Independent second-person attestation for a supervised handoff.
-- Development-only capability, not a policy requiring two managers for all
-- businesses and not proof of recipient identity or credential delivery.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=20 AND name='independent_handoff_attestation') AS already_applied \gset
\if :already_applied
\echo 'Migration 0020 already applied.'
\else
CREATE TABLE control.enrollment_handoff_verifier_grants (
 account_id uuid NOT NULL,
 organization_id uuid NOT NULL,
 granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(account_id,organization_id),
 FOREIGN KEY(account_id,organization_id) REFERENCES control.organization_memberships(account_id,organization_id) ON DELETE RESTRICT
);
CREATE TABLE control.independent_handoff_attestations (
 request_id uuid PRIMARY KEY REFERENCES control.recipient_handoff_challenges(request_id) ON DELETE RESTRICT,
 organization_id uuid NOT NULL,
 verifier_account_id uuid NOT NULL,
 verifier_session_id uuid NOT NULL REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 credential_id uuid NOT NULL REFERENCES control.initial_credential_writes(provider_credential_id) ON DELETE RESTRICT,
 attested_at timestamptz NOT NULL,
 FOREIGN KEY(verifier_account_id,organization_id) REFERENCES control.identity_accounts(id,organization_id) ON DELETE RESTRICT
);
REVOKE ALL ON TABLE control.enrollment_handoff_verifier_grants,control.independent_handoff_attestations
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- The verifier is a distinct, currently eligible scoped account with its own
-- explicit grant. The confirming actor's original local session must still
-- be eligible. Provider MFA/liveness of the verifier is checked by the server.
CREATE FUNCTION control.resolve_independent_handoff_nonce(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_verifier uuid; v_session uuid; v_original uuid; v_original_session uuid;
 v_binding control.customer_session_bindings%ROWTYPE; v_nonce uuid;
BEGIN
 SELECT account_id,session_id INTO v_verifier,v_session
 FROM control.resolve_enrollment_approver(p_issuer,p_subject,p_sid,p_org);
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM 1 FROM control.enrollment_handoff_verifier_grants
 WHERE account_id=v_verifier AND organization_id=p_org FOR SHARE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT r.reserved_by,h.confirmed_session_id INTO v_original,v_original_session
 FROM control.provider_enrollment_reservations r
 JOIN control.recipient_handoff_challenges h ON h.request_id=r.request_id
 WHERE r.request_id=p_request AND r.organization_id=p_org AND r.issuer=p_issuer COLLATE "C"
 AND h.confirmed_at IS NOT NULL AND h.expires_at>clock_timestamp();
 IF NOT FOUND OR v_original=v_verifier OR v_original_session=v_session THEN RETURN NULL; END IF;
 SELECT * INTO v_binding FROM control.customer_session_bindings WHERE session_id=v_original_session
 AND account_id=v_original AND issuer=p_issuer COLLATE "C";
 IF NOT FOUND THEN RETURN NULL; END IF;
 v_nonce:=control.resolve_recipient_handoff_nonce(p_request,p_org,v_binding.issuer,v_binding.subject,v_binding.provider_session_id);
 IF v_nonce IS NULL THEN RETURN NULL; END IF;
 -- Recheck handoff after the original actor and request locks are held.
 PERFORM 1 FROM control.recipient_handoff_challenges WHERE request_id=p_request
 AND confirmed_at IS NOT NULL AND confirmed_session_id=v_original_session AND expires_at>clock_timestamp() FOR SHARE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN v_nonce;
END
$fn$;

CREATE FUNCTION control.attest_independent_handoff(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_nonce uuid,p_provider_subject uuid,p_credential uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_verifier uuid; v_session uuid; v_now timestamptz;
BEGIN
 IF p_nonce IS NULL OR p_provider_subject IS NULL OR p_credential IS NULL THEN RETURN false; END IF;
 v_nonce:=control.resolve_independent_handoff_nonce(p_request,p_org,p_issuer,p_subject,p_sid);
 IF v_nonce IS NULL OR v_nonce<>p_nonce THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_verifier,v_session
 FROM control.resolve_enrollment_approver(p_issuer,p_subject,p_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 IF NOT EXISTS(SELECT 1 FROM control.provider_enrollment_reservations r
 JOIN control.initial_credential_writes w ON w.request_id=r.request_id
 JOIN control.recipient_handoff_challenges h ON h.request_id=r.request_id
 WHERE r.request_id=p_request AND r.organization_id=p_org AND r.reserved_by<>v_verifier
 AND r.provider_subject=p_provider_subject AND w.provider_credential_id=p_credential
 AND w.observed_at IS NOT NULL AND h.confirmed_at IS NOT NULL
 AND h.expires_at>v_now AND r.expires_at>v_now) THEN RETURN false; END IF;
 INSERT INTO control.independent_handoff_attestations(request_id,organization_id,verifier_account_id,verifier_session_id,credential_id,attested_at)
 VALUES(p_request,p_org,v_verifier,v_session,p_credential,v_now) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END
$fn$;
REVOKE ALL ON FUNCTION control.resolve_independent_handoff_nonce(uuid,uuid,text,text,text),
 control.attest_independent_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (20,'independent_handoff_attestation');
\endif
COMMIT;
