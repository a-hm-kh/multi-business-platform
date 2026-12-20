-- Bind every scoped management operation to the immutable original authentication instant.
-- A refreshed or reauthenticated token with the same provider sid cannot borrow a different local session.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=28 AND name='account_management_authentication_binding') AS already_applied \gset
\if :already_applied
\echo 'Migration 0028 already applied.'
\else
DROP FUNCTION control.list_own_customer_sessions(uuid,text,text,text);
DROP FUNCTION control.revoke_own_customer_session(uuid,text,text,text,uuid);
DROP FUNCTION control.list_managed_customer_sessions(uuid,text,text,text,uuid);
DROP FUNCTION control.revoke_managed_customer_session(uuid,text,text,text,uuid);
DROP FUNCTION control.suspend_ordinary_account(uuid,text,text,text,uuid);
DROP FUNCTION control.resolve_account_operation_actor(uuid,text,text,text);

CREATE FUNCTION control.resolve_account_operation_actor(p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS TABLE(account_id uuid,session_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 RETURN QUERY
 SELECT a.id,s.id FROM control.customer_session_bindings b
 JOIN control.external_identities e ON e.issuer=b.issuer AND e.subject=b.subject AND e.account_id=b.account_id
 JOIN control.identity_accounts a ON a.id=b.account_id
 JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=a.id
 JOIN control.organization_memberships m ON m.account_id=a.id AND m.organization_id=s.organization_id
 JOIN control.organizations o ON o.id=m.organization_id
 WHERE b.issuer=p_issuer AND b.subject=p_subject AND b.provider_session_id=p_sid
 AND s.organization_id=p_org AND a.organization_id=p_org AND e.is_active AND a.is_active
 AND m.is_active AND o.status='active' AND s.revoked_at IS NULL
 AND s.authenticated_at=p_auth AND p_auth<=clock_timestamp()
 AND p_auth>clock_timestamp()-interval '12 hours'
 AND s.issued_at<=clock_timestamp() AND s.expires_at>clock_timestamp()
 FOR SHARE OF b,e,a,s,m,o;
END
$fn$;

CREATE FUNCTION control.suspend_ordinary_account(p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_target uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid;
BEGIN
 IF p_org IS NULL OR p_target IS NULL THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_org::text,52404));
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_account_operation_actor(p_org,p_issuer,p_subject,p_sid,p_auth);
 IF NOT FOUND OR NOT control.can_manage_ordinary_account(p_org,v_actor,p_target) THEN RETURN false; END IF;
 UPDATE control.identity_accounts SET is_active=false WHERE id=p_target AND organization_id=p_org AND is_active;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO control.account_management_audit(organization_id,actor_account_id,actor_session_id,target_account_id,action)
 VALUES(p_org,v_actor,v_session,p_target,'account_suspended');
 RETURN true;
END
$fn$;

CREATE FUNCTION control.revoke_managed_customer_session(p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_target_session uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_target uuid; v_row control.customer_sessions%ROWTYPE; v_now timestamptz;
BEGIN
 IF p_org IS NULL OR p_target_session IS NULL THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_org::text,52404));
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_account_operation_actor(p_org,p_issuer,p_subject,p_sid,p_auth);
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT account_id INTO v_target FROM control.customer_sessions WHERE id=p_target_session AND organization_id=p_org;
 IF NOT FOUND OR NOT control.can_manage_ordinary_account(p_org,v_actor,v_target) THEN RETURN false; END IF;
 SELECT * INTO v_row FROM control.customer_sessions WHERE id=p_target_session AND organization_id=p_org AND account_id=v_target FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 IF v_row.revoked_at IS NOT NULL THEN RETURN true; END IF;
 v_now:=greatest(clock_timestamp(),v_row.issued_at);
 UPDATE control.customer_sessions SET revoked_at=v_now WHERE id=p_target_session;
 INSERT INTO control.session_lifecycle_audit(session_id,event_type,occurred_at) VALUES(p_target_session,'revoked',v_now);
 INSERT INTO control.account_management_audit(organization_id,actor_account_id,actor_session_id,target_account_id,target_session_id,action,occurred_at)
 VALUES(p_org,v_actor,v_session,v_target,p_target_session,'session_revoked',v_now);
 RETURN true;
END
$fn$;

CREATE FUNCTION control.list_managed_customer_sessions(p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_target uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_result jsonb;
BEGIN
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_account_operation_actor(p_org,p_issuer,p_subject,p_sid,p_auth);
 IF NOT FOUND OR NOT control.can_manage_ordinary_account(p_org,v_actor,p_target) THEN RETURN NULL; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(q) ORDER BY q.issued_at DESC,q.session_id),'[]'::jsonb) INTO v_result
 FROM (SELECT id AS session_id,issued_at,expires_at,false AS is_current
 FROM control.customer_sessions WHERE account_id=p_target AND organization_id=p_org
 AND revoked_at IS NULL AND issued_at<=clock_timestamp() AND (expires_at IS NULL OR expires_at>clock_timestamp())
 ORDER BY issued_at DESC,id LIMIT 100) q;
 RETURN v_result;
END
$fn$;

CREATE FUNCTION control.revoke_own_customer_session(p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz,p_target_session uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_row control.customer_sessions%ROWTYPE; v_now timestamptz;
BEGIN
 IF p_org IS NULL OR p_target_session IS NULL THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_org::text,52404));
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_account_operation_actor(p_org,p_issuer,p_subject,p_sid,p_auth);
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO v_row FROM control.customer_sessions
 WHERE id=p_target_session AND account_id=v_actor AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 IF v_row.revoked_at IS NOT NULL THEN RETURN true; END IF;
 v_now:=greatest(clock_timestamp(),v_row.issued_at);
 UPDATE control.customer_sessions SET revoked_at=v_now WHERE id=p_target_session;
 INSERT INTO control.session_lifecycle_audit(session_id,event_type,occurred_at)
 VALUES(p_target_session,'revoked',v_now);
 INSERT INTO control.account_management_audit(organization_id,actor_account_id,actor_session_id,target_account_id,target_session_id,action,occurred_at)
 VALUES(p_org,v_actor,v_session,v_actor,p_target_session,'session_revoked',v_now);
 RETURN true;
END
$fn$;

CREATE FUNCTION control.list_own_customer_sessions(p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_result jsonb;
BEGIN
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_account_operation_actor(p_org,p_issuer,p_subject,p_sid,p_auth);
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(q) ORDER BY q.issued_at DESC,q.session_id),'[]'::jsonb) INTO v_result
 FROM (SELECT id AS session_id,issued_at,expires_at,id=v_session AS is_current
 FROM control.customer_sessions WHERE account_id=v_actor AND organization_id=p_org
 AND revoked_at IS NULL AND issued_at<=clock_timestamp() AND (expires_at IS NULL OR expires_at>clock_timestamp())
 ORDER BY issued_at DESC,id LIMIT 100) q;
 RETURN v_result;
END
$fn$;

REVOKE ALL ON FUNCTION control.list_own_customer_sessions(uuid,text,text,text,timestamptz),
 control.revoke_own_customer_session(uuid,text,text,text,timestamptz,uuid),
 control.list_managed_customer_sessions(uuid,text,text,text,timestamptz,uuid),
 control.revoke_managed_customer_session(uuid,text,text,text,timestamptz,uuid),
 control.suspend_ordinary_account(uuid,text,text,text,timestamptz,uuid),
 control.resolve_account_operation_actor(uuid,text,text,text,timestamptz)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (28,'account_management_authentication_binding');
\endif
COMMIT;
