-- Bind provider enablement and final activation to the same independently
-- proven recipient address. The email is never an identity lookup/link key.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=53 AND name='enrolled_provider_contact_binding') AS already_applied \gset
\if :already_applied
\echo 'Migration 0053 already applied.'
\else
CREATE TABLE control.enrolled_provider_contact_observations (
 request_id uuid PRIMARY KEY REFERENCES control.provider_enablements(request_id) ON DELETE RESTRICT,
 verifier_session_id uuid NOT NULL REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 issuer text COLLATE "C" NOT NULL,
 provider_subject uuid NOT NULL,
 provider_credential_id uuid NOT NULL,
 email text COLLATE "C" NOT NULL,
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON TABLE control.enrolled_provider_contact_observations FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.resolve_recipient_enablement_email(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_session uuid; v_email text;
BEGIN
 v_session:=control.resolve_recipient_owned_setup_verifier(p_request,p_org,p_issuer,p_subject,p_sid,p_auth);
 IF v_session IS NULL OR control.resolve_provider_enablement_nonce(p_request,p_org,p_issuer,p_subject,p_sid) IS NULL
 THEN RETURN NULL; END IF;
 SELECT c.email INTO v_email FROM control.enrollment_recipient_channels c
 JOIN control.provider_enrollment_reservations r ON r.request_id=c.request_id
 JOIN control.recipient_owned_setup_challenges q ON q.request_id=c.request_id
 JOIN control.recipient_password_setups p ON p.request_id=c.request_id
 WHERE c.request_id=p_request AND c.organization_id=p_org AND c.issuer=p_issuer
 AND r.provider_subject=c.provider_subject AND c.approved_session_id=v_session
 AND q.verifier_session_id=v_session AND q.verifier_auth=p_auth AND q.claimed_at IS NOT NULL
 AND p.started_session_id=v_session AND p.observed_at IS NOT NULL
 FOR SHARE OF c,r,q,p;
 RETURN v_email;
END
$fn$;

CREATE FUNCTION control.observe_bound_provider_enablement(p_request uuid,p_org uuid,p_issuer text,p_subject text,p_sid text,
 p_auth timestamptz,p_nonce uuid,p_provider_subject uuid,p_credential uuid,p_email text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_email text; v_session uuid;
BEGIN
 v_email:=control.resolve_recipient_enablement_email(p_request,p_org,p_issuer,p_subject,p_sid,p_auth);
 IF v_email IS NULL OR v_email IS DISTINCT FROM p_email COLLATE "C" THEN RETURN false; END IF;
 v_session:=control.resolve_recipient_owned_setup_verifier(p_request,p_org,p_issuer,p_subject,p_sid,p_auth);
 IF v_session IS NULL OR NOT EXISTS(
 SELECT 1 FROM control.provider_enablements e JOIN control.provider_enrollment_reservations r ON r.request_id=e.request_id
 JOIN control.recipient_password_setups p ON p.request_id=e.request_id
 WHERE e.request_id=p_request AND r.organization_id=p_org AND r.issuer=p_issuer
 AND r.ownership_nonce=p_nonce AND r.provider_subject=p_provider_subject
 AND p.provider_credential_id=p_credential AND e.started_session_id=v_session AND e.observed_at IS NULL
 ) THEN RETURN false; END IF;
 BEGIN
  INSERT INTO control.enrolled_provider_contact_observations(request_id,verifier_session_id,issuer,provider_subject,provider_credential_id,email)
  VALUES(p_request,v_session,p_issuer,p_provider_subject,p_credential,v_email);
  IF NOT control.observe_provider_enablement(p_request,p_org,p_issuer,p_subject,p_sid,p_nonce,p_provider_subject,p_credential)
  THEN RAISE EXCEPTION 'Bound enablement not observed' USING ERRCODE='23514'; END IF;
  RETURN true;
 EXCEPTION WHEN unique_violation OR check_violation THEN RETURN false;
 END;
END
$fn$;

-- Historical unbound provider observations are not new acceptance evidence.
CREATE FUNCTION control.require_bound_provider_contact_observation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NEW.observed_at IS NOT NULL AND OLD.observed_at IS NULL AND NOT EXISTS(
 SELECT 1 FROM control.enrolled_provider_contact_observations v
 JOIN control.enrollment_recipient_channels c ON c.request_id=v.request_id
 JOIN control.recipient_password_setups p ON p.request_id=v.request_id
 WHERE v.request_id=NEW.request_id AND v.verifier_session_id=NEW.started_session_id
 AND v.issuer=c.issuer AND v.provider_subject=c.provider_subject AND v.email=c.email
 AND v.provider_credential_id=p.provider_credential_id
 ) THEN RAISE EXCEPTION 'Provider enablement requires bound verified contact' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER provider_enablement_requires_bound_contact BEFORE UPDATE OF observed_at ON control.provider_enablements
 FOR EACH ROW EXECUTE FUNCTION control.require_bound_provider_contact_observation();

CREATE FUNCTION control.resolve_verified_local_activation_email(p_request uuid,p_org uuid,p_issuer text,p_actor_subject text,p_actor_sid text,
 p_target_subject text,p_target_sid text,p_auth timestamptz)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_email text;
BEGIN
 IF control.resolve_verified_local_activation_nonce(p_request,p_org,p_issuer,p_actor_subject,p_actor_sid,p_target_subject,p_target_sid,p_auth)
 IS NULL THEN RETURN NULL; END IF;
 SELECT v.email INTO v_email FROM control.enrolled_provider_contact_observations v
 JOIN control.enrollment_recipient_channels c ON c.request_id=v.request_id
 JOIN control.provider_enablements e ON e.request_id=v.request_id
 JOIN control.recipient_password_setups p ON p.request_id=v.request_id
 WHERE v.request_id=p_request AND c.organization_id=p_org AND v.issuer=p_issuer
 AND v.provider_subject::text=p_target_subject AND v.email=c.email
 AND v.verifier_session_id=e.started_session_id AND v.provider_credential_id=p.provider_credential_id
 AND e.observed_at IS NOT NULL
 FOR SHARE OF v,c,e,p;
 RETURN v_email;
END
$fn$;

-- The credential/subject/recipient tuple must be durable before local account
-- activation. Only the trusted live provider readback wrapper may activate.
CREATE FUNCTION control.activate_bound_provider_enrollment(p_request uuid,p_org uuid,p_issuer text,p_actor_subject text,p_actor_sid text,
 p_target_subject text,p_target_sid text,p_auth timestamptz,p_nonce uuid,p_credential uuid,p_email text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_email text;
BEGIN
 v_email:=control.resolve_verified_local_activation_email(p_request,p_org,p_issuer,p_actor_subject,p_actor_sid,p_target_subject,p_target_sid,p_auth);
 IF v_email IS NULL OR v_email IS DISTINCT FROM p_email COLLATE "C" THEN RETURN false; END IF;
 RETURN control.activate_verified_provider_enrollment(p_request,p_org,p_issuer,p_actor_subject,p_actor_sid,
 p_target_subject,p_target_sid,p_auth,p_nonce,p_credential);
END
$fn$;
REVOKE ALL ON FUNCTION control.resolve_recipient_enablement_email(uuid,uuid,text,text,text,timestamptz),
 control.observe_bound_provider_enablement(uuid,uuid,text,text,text,timestamptz,uuid,uuid,uuid,text),
 control.require_bound_provider_contact_observation(),
 control.resolve_verified_local_activation_email(uuid,uuid,text,text,text,text,text,timestamptz),
 control.activate_bound_provider_enrollment(uuid,uuid,text,text,text,text,text,timestamptz,uuid,uuid,text)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- Close the old direct activation/observation capabilities for known runtime
-- roles in disposable installations; the SECURITY DEFINER wrappers retain
-- their internal invocation. No new role or broad grant is created.
DO $role$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='platform_local_activation_runtime') THEN
  EXECUTE 'REVOKE EXECUTE ON FUNCTION control.activate_verified_provider_enrollment(uuid,uuid,text,text,text,text,text,timestamptz,uuid,uuid) FROM platform_local_activation_runtime';
 END IF;
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='platform_credential_setup_runtime') THEN
  EXECUTE 'REVOKE EXECUTE ON FUNCTION control.observe_provider_enablement(uuid,uuid,text,text,text,uuid,uuid,uuid) FROM platform_credential_setup_runtime';
 END IF;
END
$role$;
INSERT INTO control.schema_migrations(version,name) VALUES(53,'enrolled_provider_contact_binding');
\endif
COMMIT;
