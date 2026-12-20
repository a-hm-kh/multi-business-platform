-- Development-only provider enablement prerequisite. Local account stays inactive.
-- No automatic re-dispatch after a committed intent, even on uncertain outcome.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=22 AND name='provider_enablement') AS already_applied \gset
\if :already_applied
\echo 'Migration 0022 already applied.'
\else
CREATE TABLE control.provider_enablements (
 request_id uuid PRIMARY KEY REFERENCES control.recipient_password_setups(request_id) ON DELETE RESTRICT,
 started_at timestamptz NOT NULL,
 started_session_id uuid NOT NULL REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 observed_at timestamptz,
 CHECK (observed_at IS NULL OR observed_at>=started_at)
);
REVOKE ALL ON TABLE control.provider_enablements FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.resolve_provider_enablement_nonce(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_actor uuid; v_session uuid;
BEGIN
 v_nonce:=control.resolve_recipient_password_nonce(p_request,p_org,p_issuer,p_subject,p_sid);
 IF v_nonce IS NULL THEN RETURN NULL; END IF;
 SELECT account_id,session_id INTO v_actor,v_session
 FROM control.resolve_enrollment_approver(p_issuer,p_subject,p_sid,p_org);
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM 1 FROM control.enrollment_activator_grants
 WHERE account_id=v_actor AND organization_id=p_org FOR SHARE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM 1 FROM control.recipient_password_setups WHERE request_id=p_request
 AND started_session_id=v_session AND observed_at IS NOT NULL AND provider_credential_id IS NOT NULL FOR SHARE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN v_nonce;
END
$fn$;

CREATE FUNCTION control.begin_provider_enablement(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_nonce uuid,p_provider_subject uuid,p_credential uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_actor uuid; v_session uuid; v_now timestamptz;
BEGIN
 IF p_nonce IS NULL OR p_provider_subject IS NULL OR p_credential IS NULL THEN RETURN false; END IF;
 v_nonce:=control.resolve_provider_enablement_nonce(p_request,p_org,p_issuer,p_subject,p_sid);
 IF v_nonce IS NULL OR v_nonce<>p_nonce THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_enrollment_approver(p_issuer,p_subject,p_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 IF NOT EXISTS(SELECT 1 FROM control.provider_enrollment_reservations r
 JOIN control.recipient_password_setups p ON p.request_id=r.request_id
 JOIN control.recipient_handoff_challenges h ON h.request_id=r.request_id
 WHERE r.request_id=p_request AND r.organization_id=p_org AND r.provider_subject=p_provider_subject
 AND p.provider_credential_id=p_credential AND p.observed_at IS NOT NULL
 AND p.started_session_id=v_session AND h.expires_at>v_now AND r.expires_at>v_now)
 THEN RETURN false; END IF;
 INSERT INTO control.provider_enablements(request_id,started_at,started_session_id)
 VALUES(p_request,v_now,v_session) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END
$fn$;

CREATE FUNCTION control.observe_provider_enablement(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_nonce uuid,p_provider_subject uuid,p_credential uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_nonce uuid; v_actor uuid; v_session uuid; v_now timestamptz;
BEGIN
 IF p_nonce IS NULL OR p_provider_subject IS NULL OR p_credential IS NULL THEN RETURN false; END IF;
 v_nonce:=control.resolve_provider_enablement_nonce(p_request,p_org,p_issuer,p_subject,p_sid);
 IF v_nonce IS NULL OR v_nonce<>p_nonce THEN RETURN false; END IF;
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_enrollment_approver(p_issuer,p_subject,p_sid,p_org);
 IF NOT FOUND THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 IF NOT EXISTS(SELECT 1 FROM control.provider_enrollment_reservations r
 JOIN control.recipient_password_setups p ON p.request_id=r.request_id
 JOIN control.recipient_handoff_challenges h ON h.request_id=r.request_id
 WHERE r.request_id=p_request AND r.organization_id=p_org AND r.provider_subject=p_provider_subject
 AND p.provider_credential_id=p_credential AND p.observed_at IS NOT NULL
 AND p.started_session_id=v_session AND h.expires_at>v_now AND r.expires_at>v_now)
 THEN RETURN false; END IF;
 UPDATE control.provider_enablements SET observed_at=v_now
 WHERE request_id=p_request AND started_session_id=v_session AND observed_at IS NULL;
 RETURN FOUND;
END
$fn$;
REVOKE ALL ON FUNCTION control.resolve_provider_enablement_nonce(uuid,uuid,text,text,text),
 control.begin_provider_enablement(uuid,uuid,text,text,text,uuid,uuid,uuid),
 control.observe_provider_enablement(uuid,uuid,text,text,text,uuid,uuid,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (22,'provider_enablement');
\endif
COMMIT;
