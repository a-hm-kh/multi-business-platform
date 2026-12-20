-- Rollback-only staging, legacy bypass and activation boundary checks.
BEGIN;
CREATE ROLE platform_provider_stage_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_provider_stage_fixture;
GRANT EXECUTE ON FUNCTION control.resolve_provider_staging_nonce(uuid,uuid,text,text,text),
 control.stage_reserved_provider_enrollment(uuid,uuid,text,text,text,uuid,uuid) TO platform_provider_stage_fixture;
DO $test$
DECLARE
 org uuid:=gen_random_uuid(); foreign_org uuid:=gen_random_uuid();
 actor uuid:=gen_random_uuid(); other_actor uuid:=gen_random_uuid();
 req uuid:=gen_random_uuid(); pending_req uuid:=gen_random_uuid(); cancelled_req uuid:=gen_random_uuid();
 nonce uuid; pending_nonce uuid; cancelled_nonce uuid; v_subject uuid:=gen_random_uuid();
 cancelled_subject uuid:=gen_random_uuid(); v_account uuid; v_session uuid; v_staged_at timestamptz;
 iss text:='https://provider-stage.invalid';
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(org,'Provider stage fixture','restaurant','active','USD','UTC','en'),
       (foreign_org,'Other fixture','restaurant','active','USD','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(actor,org,true),(other_actor,org,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(actor,org,true),(other_actor,org,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(iss,'actor',actor,true),(iss,'other',other_actor,true);
 INSERT INTO control.enrollment_approver_grants(account_id,organization_id) VALUES(actor,org),(other_actor,org);
 INSERT INTO control.enrollment_activator_grants(account_id,organization_id) VALUES(actor,org);
 v_session:=control.issue_customer_session(iss,'actor','device',org, date_trunc('second',transaction_timestamp()));
 IF v_session IS NULL OR control.issue_customer_session(iss,'other','device',org, date_trunc('second',transaction_timestamp())) IS NULL
 THEN RAISE EXCEPTION 'Missing fixture actor session'; END IF;
 nonce:=control.reserve_provider_enrollment(req,org,iss,'actor','device');
 pending_nonce:=control.reserve_provider_enrollment(pending_req,org,iss,'actor','device');
 cancelled_nonce:=control.reserve_provider_enrollment(cancelled_req,org,iss,'actor','device');
 IF nonce IS NULL OR pending_nonce IS NULL OR cancelled_nonce IS NULL
 OR NOT control.bind_provider_enrollment(req,org,iss,'actor','device',nonce,v_subject)
 OR NOT control.bind_provider_enrollment(cancelled_req,org,iss,'actor','device',cancelled_nonce,cancelled_subject)
 OR control.cancel_provider_enrollment(cancelled_req,org,iss,'actor','device') IS NULL
 THEN RAISE EXCEPTION 'Provider staging fixture setup failed'; END IF;
 IF control.stage_customer_enrollment(req,org,iss,v_subject::text) IS NOT NULL
 OR control.activate_customer_enrollment(req,org,iss,'actor','device')
 THEN RAISE EXCEPTION 'Legacy staging or activation bypass'; END IF;
 IF has_function_privilege('platform_runtime','control.resolve_provider_staging_nonce(uuid,uuid,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_enrollment_writer','control.stage_reserved_provider_enrollment(uuid,uuid,text,text,text,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_session_writer','control.stage_reserved_provider_enrollment(uuid,uuid,text,text,text,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_provider_stage_fixture','control.stage_enrollment_inactive_core(uuid,uuid,text,text)','EXECUTE')
 OR has_function_privilege('platform_provider_stage_fixture','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_table_privilege('platform_provider_stage_fixture','control.provider_enrollment_reservations','SELECT')
 OR has_table_privilege('platform_provider_stage_fixture','control.approved_enrollments','UPDATE')
 THEN RAISE EXCEPTION 'Provider staging privilege boundary failed'; END IF;
 SET LOCAL ROLE platform_provider_stage_fixture;
 IF control.resolve_provider_staging_nonce(req,foreign_org,iss,'actor','device') IS NOT NULL
 OR control.resolve_provider_staging_nonce(req,org,iss,'other','device') IS NOT NULL
 OR control.resolve_provider_staging_nonce(req,org,iss,'actor','unknown') IS NOT NULL
 OR control.resolve_provider_staging_nonce(pending_req,org,iss,'actor','device') IS NOT NULL
 OR control.resolve_provider_staging_nonce(cancelled_req,org,iss,'actor','device') IS NOT NULL
 OR control.stage_reserved_provider_enrollment(req,org,iss,'actor','device',pending_nonce,v_subject) IS NOT NULL
 OR control.stage_reserved_provider_enrollment(req,org,iss,'actor','device',nonce,cancelled_subject) IS NOT NULL
 OR control.stage_reserved_provider_enrollment(cancelled_req,org,iss,'actor','device',cancelled_nonce,cancelled_subject) IS NOT NULL
 THEN RAISE EXCEPTION 'Invalid provider staging accepted'; END IF;
 IF control.resolve_provider_staging_nonce(req,org,iss,'actor','device') IS DISTINCT FROM nonce
 THEN RAISE EXCEPTION 'Staging nonce lookup failed'; END IF;
 v_account:=control.stage_reserved_provider_enrollment(req,org,iss,'actor','device',nonce,v_subject);
 IF v_account IS NULL THEN RAISE EXCEPTION 'Provider staging failed'; END IF;
 RESET ROLE;
 SELECT staged_at INTO v_staged_at FROM control.provider_enrollment_reservations WHERE request_id=req;
 SET LOCAL ROLE platform_provider_stage_fixture;
 IF control.stage_reserved_provider_enrollment(req,org,iss,'actor','device',nonce,v_subject) IS DISTINCT FROM v_account
 THEN RAISE EXCEPTION 'Exact stage retry failed'; END IF;
 RESET ROLE;
 IF control.stage_customer_enrollment(req,org,iss,v_subject::text) IS NOT NULL
 OR control.activate_customer_enrollment(req,org,iss,'actor','device')
 OR control.cancel_provider_enrollment(req,org,iss,'actor','device') IS NOT NULL
 OR control.issue_customer_session(iss,v_subject::text,'target-device',org, date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR NOT EXISTS(SELECT 1 FROM control.provider_enrollment_reservations r
  JOIN control.approved_enrollments a ON a.request_id=r.approval_request_id
  JOIN control.identity_accounts i ON i.id=a.account_id
  JOIN control.organization_memberships m ON m.account_id=i.id AND m.organization_id=r.organization_id
  JOIN control.external_identities e ON e.account_id=i.id AND e.issuer=r.issuer AND e.subject=r.provider_subject::text
  WHERE r.request_id=req AND r.staged_at=v_staged_at AND r.staged_at=a.staged_at AND r.staged_by=actor
  AND r.staged_session_id=v_session AND i.id=v_account AND NOT i.is_active AND NOT m.is_active AND NOT e.is_active
  AND a.activated_at IS NULL AND a.cancelled_at IS NULL)
 OR EXISTS(SELECT 1 FROM control.customer_sessions WHERE account_id=v_account)
 THEN RAISE EXCEPTION 'Provider staging state or activation boundary failed'; END IF;
 UPDATE control.identity_accounts SET is_active=false WHERE id=actor;
 UPDATE control.identity_accounts SET is_active=true WHERE id=actor;
 SET LOCAL ROLE platform_provider_stage_fixture;
 IF control.resolve_provider_staging_nonce(req,org,iss,'actor','device') IS NOT NULL
 OR control.stage_reserved_provider_enrollment(req,org,iss,'actor','device',nonce,v_subject) IS NOT NULL
 THEN RAISE EXCEPTION 'Revoked session accepted'; END IF;
 RESET ROLE;
END
$test$;
ROLLBACK;
