-- Durable suspension reconciliation, scoped to the exact reserved provider identity.
-- A pending intent is not proof of provider disablement. No auto-reenable.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=27 AND name='provider_suspension_reconciliation') AS already_applied \gset
\if :already_applied
\echo 'Migration 0027 already applied.'
\else
CREATE TABLE control.provider_suspension_reconciliation (
 request_id uuid PRIMARY KEY REFERENCES control.provider_enrollment_reservations(request_id) ON DELETE RESTRICT,
 audit_id uuid NOT NULL UNIQUE REFERENCES control.account_management_audit(id) ON DELETE RESTRICT,
 queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 observed_at timestamptz,
 CHECK (observed_at IS NULL OR observed_at>=queued_at)
);
REVOKE ALL ON TABLE control.provider_suspension_reconciliation FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

-- This trigger commits the local denial and external reconciliation intent in
-- the same transaction. No provider operation is performed inside that transaction.
CREATE FUNCTION control.queue_provider_suspension() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NEW.action='account_suspended' THEN
  INSERT INTO control.provider_suspension_reconciliation(request_id,audit_id)
  SELECT r.request_id,NEW.id FROM control.provider_enrollment_reservations r
  JOIN control.approved_enrollments a ON a.request_id=r.approval_request_id
  JOIN control.identity_accounts i ON i.id=a.account_id
  WHERE a.account_id=NEW.target_account_id AND r.organization_id=NEW.organization_id
  AND a.activated_at IS NOT NULL AND a.cancelled_at IS NULL AND NOT i.is_active
  ON CONFLICT(request_id) DO NOTHING;
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER queue_provider_suspension_after_audit AFTER INSERT ON control.account_management_audit
 FOR EACH ROW EXECUTE FUNCTION control.queue_provider_suspension();

-- Trusted dedicated worker, not a user-facing function. Only returns the exact
-- reservation currently tied to the suspended local account and its audit.
CREATE FUNCTION control.resolve_pending_provider_suspension(p_request uuid)
RETURNS TABLE(organization_id uuid,ownership_nonce uuid,provider_subject uuid,credential_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 RETURN QUERY
 SELECT r.organization_id,r.ownership_nonce,r.provider_subject,p.provider_credential_id
 FROM control.provider_suspension_reconciliation q
 JOIN control.provider_enrollment_reservations r ON r.request_id=q.request_id
 JOIN control.approved_enrollments a ON a.request_id=r.approval_request_id
 JOIN control.account_management_audit h ON h.id=q.audit_id
 JOIN control.identity_accounts i ON i.id=a.account_id AND i.organization_id=r.organization_id
 JOIN control.recipient_password_setups p ON p.request_id=r.request_id
 JOIN control.external_identities x ON x.account_id=i.id AND x.issuer=r.issuer AND x.subject=r.provider_subject::text
 WHERE q.request_id=p_request AND q.observed_at IS NULL AND a.activated_at IS NOT NULL
 AND a.cancelled_at IS NULL AND NOT i.is_active AND h.action='account_suspended'
 AND h.target_account_id=i.id AND h.organization_id=r.organization_id
 AND p.observed_at IS NOT NULL AND p.provider_credential_id IS NOT NULL
 FOR SHARE OF q,r,a,h,i,p,x;
END
$fn$;

CREATE FUNCTION control.observe_provider_suspension(p_request uuid,p_org uuid,p_nonce uuid,p_subject uuid,p_credential uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_request IS NULL OR p_org IS NULL OR p_nonce IS NULL OR p_subject IS NULL OR p_credential IS NULL THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_request::text,52405));
 IF NOT EXISTS(SELECT 1 FROM control.resolve_pending_provider_suspension(p_request) r
 WHERE r.organization_id=p_org AND r.ownership_nonce=p_nonce AND r.provider_subject=p_subject
 AND r.credential_id=p_credential) THEN RETURN false; END IF;
 UPDATE control.provider_suspension_reconciliation SET observed_at=clock_timestamp()
 WHERE request_id=p_request AND observed_at IS NULL;
 RETURN FOUND;
END
$fn$;
REVOKE ALL ON FUNCTION control.queue_provider_suspension(),control.resolve_pending_provider_suspension(uuid),
 control.observe_provider_suspension(uuid,uuid,uuid,uuid,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (27,'provider_suspension_reconciliation');
\endif
COMMIT;
