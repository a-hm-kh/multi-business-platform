-- Scoped local account and session management. No provider token or device secret
-- is returned. External logout delivery/reconciliation remains a separate gate.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=25 AND name='scoped_account_management') AS already_applied \gset
\if :already_applied
\echo 'Migration 0025 already applied.'
\else
CREATE TABLE control.account_manager_grants (
 account_id uuid NOT NULL,
 organization_id uuid NOT NULL,
 granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(account_id,organization_id),
 FOREIGN KEY(account_id,organization_id) REFERENCES control.organization_memberships(account_id,organization_id) ON DELETE RESTRICT
);
CREATE TABLE control.account_management_audit (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 organization_id uuid NOT NULL,
 actor_account_id uuid NOT NULL,
 actor_session_id uuid NOT NULL REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 target_account_id uuid NOT NULL,
 target_session_id uuid REFERENCES control.customer_sessions(id) ON DELETE RESTRICT,
 action text NOT NULL CHECK(action IN ('session_revoked','account_suspended')),
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(actor_account_id,organization_id) REFERENCES control.identity_accounts(id,organization_id) ON DELETE RESTRICT,
 FOREIGN KEY(target_account_id,organization_id) REFERENCES control.identity_accounts(id,organization_id) ON DELETE RESTRICT,
 CHECK ((action='session_revoked')=(target_session_id IS NOT NULL))
);
REVOKE ALL ON TABLE control.account_manager_grants,control.account_management_audit
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.resolve_account_operation_actor(p_org uuid,p_issuer text,p_subject text,p_sid text)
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
 AND s.issued_at<=clock_timestamp() AND (s.expires_at IS NULL OR s.expires_at>clock_timestamp())
 FOR SHARE OF b,e,a,s,m,o;
END
$fn$;

-- Management of privileged targets is deliberately not exposed by this ordinary
-- account capability; their hierarchy/recovery policy must be approved separately.
CREATE FUNCTION control.can_manage_ordinary_account(p_org uuid,p_actor uuid,p_target uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_actor IS NULL OR p_target IS NULL OR p_actor=p_target THEN RETURN false; END IF;
 PERFORM 1 FROM control.account_manager_grants
 WHERE account_id=p_actor AND organization_id=p_org FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM 1 FROM control.identity_accounts a
 JOIN control.organization_memberships m ON m.account_id=a.id AND m.organization_id=a.organization_id
 WHERE a.id=p_target AND a.organization_id=p_org AND a.is_active AND m.is_active FOR SHARE OF a,m;
 IF NOT FOUND THEN RETURN false; END IF;
 RETURN NOT EXISTS(SELECT 1 FROM control.account_manager_grants WHERE account_id=p_target AND organization_id=p_org)
 AND NOT EXISTS(SELECT 1 FROM control.enrollment_approver_grants WHERE account_id=p_target AND organization_id=p_org)
 AND NOT EXISTS(SELECT 1 FROM control.enrollment_activator_grants WHERE account_id=p_target AND organization_id=p_org)
 AND NOT EXISTS(SELECT 1 FROM control.enrollment_handoff_verifier_grants WHERE account_id=p_target AND organization_id=p_org);
END
$fn$;

-- Issue only for an already activated provider-backed ordinary account.
-- The caller verifies the exact signed bearer and current provider session.
-- Privileged issuance remains on the distinct MFA policy path.
CREATE FUNCTION control.issue_ordinary_customer_session(p_org uuid,p_issuer text,p_subject text,p_sid text,p_auth timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_account uuid;
BEGIN
 IF p_org IS NULL OR p_issuer IS NULL OR p_subject IS NULL OR p_sid IS NULL
 OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR btrim(p_issuer)=''
 OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject)=''
 OR char_length(p_sid) NOT BETWEEN 1 AND 512 OR btrim(p_sid)='' THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_subject,p_sid)::text,52401));
 SELECT i.id INTO v_account FROM control.external_identities x
 JOIN control.identity_accounts i ON i.id=x.account_id
 JOIN control.organization_memberships m ON m.account_id=i.id AND m.organization_id=i.organization_id
 JOIN control.approved_enrollments a ON a.account_id=i.id AND a.organization_id=i.organization_id
 JOIN control.provider_enrollment_reservations r ON r.approval_request_id=a.request_id
 WHERE x.issuer=p_issuer AND x.subject=p_subject AND i.organization_id=p_org
 AND i.is_active AND m.is_active AND x.is_active AND a.activated_at IS NOT NULL AND a.cancelled_at IS NULL
 AND r.issuer=x.issuer AND r.provider_subject::text=x.subject
 FOR SHARE OF i,m,x,a,r;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF EXISTS(SELECT 1 FROM control.account_manager_grants WHERE account_id=v_account AND organization_id=p_org)
 OR EXISTS(SELECT 1 FROM control.enrollment_approver_grants WHERE account_id=v_account AND organization_id=p_org)
 OR EXISTS(SELECT 1 FROM control.enrollment_activator_grants WHERE account_id=v_account AND organization_id=p_org)
 OR EXISTS(SELECT 1 FROM control.enrollment_handoff_verifier_grants WHERE account_id=v_account AND organization_id=p_org)
 THEN RETURN NULL; END IF;
 RETURN control.issue_customer_session(p_issuer,p_subject,p_sid,p_org,p_auth);
END
$fn$;

-- Self listing returns at most 100 current local sessions, ordered by issue time.
-- No raw provider session identifiers or token data are exposed.
CREATE FUNCTION control.list_own_customer_sessions(p_org uuid,p_issuer text,p_subject text,p_sid text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_result jsonb;
BEGIN
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_account_operation_actor(p_org,p_issuer,p_subject,p_sid);
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(q) ORDER BY q.issued_at DESC,q.session_id),'[]'::jsonb) INTO v_result
 FROM (SELECT id AS session_id,issued_at,expires_at,id=v_session AS is_current
 FROM control.customer_sessions WHERE account_id=v_actor AND organization_id=p_org
 AND revoked_at IS NULL AND issued_at<=clock_timestamp() AND (expires_at IS NULL OR expires_at>clock_timestamp())
 ORDER BY issued_at DESC,id LIMIT 100) q;
 RETURN v_result;
END
$fn$;

CREATE FUNCTION control.revoke_own_customer_session(p_org uuid,p_issuer text,p_subject text,p_sid text,p_target_session uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_row control.customer_sessions%ROWTYPE; v_now timestamptz;
BEGIN
 IF p_org IS NULL OR p_target_session IS NULL THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_org::text,52404));
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_account_operation_actor(p_org,p_issuer,p_subject,p_sid);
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

-- The server verifies recent actor MFA and provider liveness; SQL rechecks
-- explicit manager authority and exact scope. The existing account trigger
-- atomically revokes every active local session. No account is deleted.
CREATE FUNCTION control.suspend_ordinary_account(p_org uuid,p_issuer text,p_subject text,p_sid text,p_target uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid;
BEGIN
 IF p_org IS NULL OR p_target IS NULL THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_org::text,52404));
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_account_operation_actor(p_org,p_issuer,p_subject,p_sid);
 IF NOT FOUND OR NOT control.can_manage_ordinary_account(p_org,v_actor,p_target) THEN RETURN false; END IF;
 UPDATE control.identity_accounts SET is_active=false WHERE id=p_target AND organization_id=p_org AND is_active;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO control.account_management_audit(organization_id,actor_account_id,actor_session_id,target_account_id,action)
 VALUES(p_org,v_actor,v_session,p_target,'account_suspended');
 RETURN true;
END
$fn$;
CREATE FUNCTION control.list_managed_customer_sessions(p_org uuid,p_issuer text,p_subject text,p_sid text,p_target uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_result jsonb;
BEGIN
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_account_operation_actor(p_org,p_issuer,p_subject,p_sid);
 IF NOT FOUND OR NOT control.can_manage_ordinary_account(p_org,v_actor,p_target) THEN RETURN NULL; END IF;
 SELECT coalesce(jsonb_agg(to_jsonb(q) ORDER BY q.issued_at DESC,q.session_id),'[]'::jsonb) INTO v_result
 FROM (SELECT id AS session_id,issued_at,expires_at,false AS is_current
 FROM control.customer_sessions WHERE account_id=p_target AND organization_id=p_org
 AND revoked_at IS NULL AND issued_at<=clock_timestamp() AND (expires_at IS NULL OR expires_at>clock_timestamp())
 ORDER BY issued_at DESC,id LIMIT 100) q;
 RETURN v_result;
END
$fn$;

CREATE FUNCTION control.revoke_managed_customer_session(p_org uuid,p_issuer text,p_subject text,p_sid text,p_target_session uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_actor uuid; v_session uuid; v_target uuid; v_row control.customer_sessions%ROWTYPE; v_now timestamptz;
BEGIN
 IF p_org IS NULL OR p_target_session IS NULL THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_org::text,52404));
 SELECT account_id,session_id INTO v_actor,v_session FROM control.resolve_account_operation_actor(p_org,p_issuer,p_subject,p_sid);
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

REVOKE ALL ON FUNCTION control.resolve_account_operation_actor(uuid,text,text,text),
 control.can_manage_ordinary_account(uuid,uuid,uuid),control.list_own_customer_sessions(uuid,text,text,text),
 control.issue_ordinary_customer_session(uuid,text,text,text,timestamptz),control.list_managed_customer_sessions(uuid,text,text,text,uuid),
 control.revoke_managed_customer_session(uuid,text,text,text,uuid),
 control.revoke_own_customer_session(uuid,text,text,text,uuid),control.suspend_ordinary_account(uuid,text,text,text,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (25,'scoped_account_management');
\endif
COMMIT;
