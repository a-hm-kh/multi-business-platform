-- The provider consumes a one-shot permit, resolves the exact approved
-- mailbox and sends its own native action token to that literal destination.
-- No legacy execute-actions-email fallback; no password or action link in DB.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=54 AND name='guarded_recovery_delivery') AS already_applied \gset
\if :already_applied
\echo 'Migration 0054 already applied.'
\else
CREATE TABLE control.provider_recovery_delivery_permits (
 recovery_id uuid PRIMARY KEY REFERENCES control.identity_recovery_cases(id) ON DELETE RESTRICT,
 permit_digest bytea NOT NULL UNIQUE CHECK(octet_length(permit_digest)=32),
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>issued_at),
 consumed_at timestamptz,
 delivered_at timestamptz,
 CHECK(consumed_at IS NULL OR (consumed_at>=issued_at AND consumed_at<expires_at)),
 CHECK(delivered_at IS NULL OR (consumed_at IS NOT NULL AND delivered_at>=consumed_at))
);
REVOKE ALL ON TABLE control.provider_recovery_delivery_permits FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.issue_provider_recovery_delivery(p_case uuid,p_issuer text,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_now timestamptz;
BEGIN
 IF p_case IS NULL OR p_issuer IS NULL OR p_issuer !~ '/realms/(business|platform-admin)$'
 OR p_digest IS NULL OR octet_length(p_digest)<>32 THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended(p_issuer,52446));
 IF EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines WHERE issuer=p_issuer) THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 PERFORM 1 FROM control.identity_recovery_cases r
 JOIN control.identity_security_contacts c ON c.issuer=r.issuer AND c.subject=r.subject
 WHERE r.id=p_case AND r.issuer=p_issuer AND r.completed_at IS NULL AND r.dispatch_observed_at IS NULL
 AND r.dispatch_started_at IS NOT NULL AND r.dispatch_started_at>v_now-interval '2 minutes' AND c.email=r.email
 FOR UPDATE OF r FOR SHARE OF c;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO control.provider_recovery_delivery_permits(recovery_id,permit_digest,issued_at,expires_at)
 VALUES(p_case,p_digest,v_now,v_now+interval '2 minutes') ON CONFLICT DO NOTHING;
 RETURN FOUND;
END
$fn$;

-- This is the only control DB read available to the isolated provider
-- delivery capability. No caller-supplied subject, email or credentials.
CREATE FUNCTION control.consume_provider_recovery_delivery(p_case uuid,p_issuer text,p_digest bytea)
RETURNS TABLE(subject text,email text,baseline_credential uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_case control.identity_recovery_cases%ROWTYPE; v_scope uuid; v_now timestamptz;
BEGIN
 IF p_case IS NULL OR p_issuer IS NULL OR p_issuer !~ '/realms/(business|platform-admin)$'
 OR p_digest IS NULL OR octet_length(p_digest)<>32 THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended(p_issuer,52446));
 IF EXISTS(SELECT 1 FROM control.provider_event_gap_quarantines WHERE issuer=p_issuer) THEN RETURN; END IF;
 SELECT * INTO v_case FROM control.identity_recovery_cases r WHERE r.id=p_case AND r.issuer=p_issuer;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT scope_id INTO v_scope FROM control.lock_security_subject(p_issuer,v_case.subject);
 IF NOT FOUND OR v_scope<>v_case.scope_id THEN RETURN; END IF;
 SELECT * INTO v_case FROM control.identity_recovery_cases r WHERE r.id=p_case AND r.issuer=p_issuer
 AND r.completed_at IS NULL AND r.dispatch_started_at IS NOT NULL AND r.dispatch_observed_at IS NULL FOR UPDATE;
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM control.identity_security_contacts c
 WHERE c.issuer=p_issuer AND c.subject=v_case.subject AND c.email=v_case.email) THEN RETURN; END IF;
 v_now:=clock_timestamp();
 UPDATE control.provider_recovery_delivery_permits p SET consumed_at=v_now
 WHERE p.recovery_id=p_case AND p.permit_digest=p_digest AND p.consumed_at IS NULL AND p.expires_at>v_now;
 IF NOT FOUND THEN RETURN; END IF;
 RETURN QUERY SELECT v_case.subject,v_case.email,v_case.baseline_credential;
END
$fn$;

-- Record positive SMTP return only after the provider's committed one-shot
-- consumption. Lost response leaves a durable receipt but never authorizes
-- a resend. The original recovery completion checks remain independent.
CREATE FUNCTION control.ack_provider_recovery_delivery(p_case uuid,p_issuer text,p_digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 UPDATE control.provider_recovery_delivery_permits p SET delivered_at=clock_timestamp()
 FROM control.identity_recovery_cases r
 WHERE p.recovery_id=p_case AND r.id=p.recovery_id AND r.issuer=p_issuer
 AND p.permit_digest=p_digest AND p.consumed_at IS NOT NULL AND p.delivered_at IS NULL
 AND r.dispatch_started_at IS NOT NULL;
 RETURN FOUND;
END
$fn$;

CREATE FUNCTION control.require_guarded_recovery_delivery() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NEW.dispatch_observed_at IS NOT NULL AND OLD.dispatch_observed_at IS NULL AND NOT EXISTS(
 SELECT 1 FROM control.provider_recovery_delivery_permits p WHERE p.recovery_id=NEW.id
 AND p.consumed_at IS NOT NULL AND p.delivered_at IS NOT NULL
 ) THEN RAISE EXCEPTION 'Independent provider delivery receipt required' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER recovery_dispatch_requires_provider_delivery BEFORE UPDATE OF dispatch_observed_at ON control.identity_recovery_cases
 FOR EACH ROW EXECUTE FUNCTION control.require_guarded_recovery_delivery();

-- An uncertain worker response after a positive provider receipt may be
-- reconciled without resending the email. No receipt can be manufactured by
-- the dispatch worker; it has no provider-side consume/ack permission.
CREATE FUNCTION control.reconcile_provider_recovery_delivery(p_issuer text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_case uuid; v_subject text;
BEGIN
 SELECT r.id,r.subject INTO v_case,v_subject FROM control.identity_recovery_cases r
 JOIN control.provider_recovery_delivery_permits p ON p.recovery_id=r.id
 WHERE r.issuer=p_issuer AND r.dispatch_observed_at IS NULL AND r.completed_at IS NULL
 AND p.delivered_at IS NOT NULL
 ORDER BY p.delivered_at,r.id LIMIT 1 FOR UPDATE OF r SKIP LOCKED;
 IF NOT FOUND THEN RETURN false; END IF;
 RETURN control.observe_identity_recovery_dispatch(v_case,p_issuer,v_subject);
END
$fn$;
REVOKE ALL ON FUNCTION control.issue_provider_recovery_delivery(uuid,text,bytea),
 control.consume_provider_recovery_delivery(uuid,text,bytea),
 control.ack_provider_recovery_delivery(uuid,text,bytea),
 control.require_guarded_recovery_delivery(),control.reconcile_provider_recovery_delivery(text)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(54,'guarded_recovery_delivery');
\endif
COMMIT;
