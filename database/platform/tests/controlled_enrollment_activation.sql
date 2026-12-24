-- Rollback-only controlled activation test. No production role or users.
BEGIN;
CREATE ROLE platform_activation_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_activation_fixture;
GRANT EXECUTE ON FUNCTION control.activate_customer_enrollment(uuid,uuid,text,text,text) TO platform_activation_fixture;
DO $test$
DECLARE
 org uuid:=gen_random_uuid(); foreign_org uuid:=gen_random_uuid();
 actor uuid:=gen_random_uuid(); approver_only uuid:=gen_random_uuid();
 req uuid:=gen_random_uuid(); pending uuid:=gen_random_uuid(); cancelled uuid:=gen_random_uuid();
 expired uuid:=gen_random_uuid(); legacy uuid:=gen_random_uuid(); partial_req uuid:=gen_random_uuid();
 actor_session uuid; account uuid; expired_account uuid; partial_account uuid;
 activation_time timestamptz;
 iss text:='https://activation.invalid';
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(org,'Activation fixture','restaurant','active','USD','UTC','en'),
       (foreign_org,'Other fixture','restaurant','active','USD','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(actor,org,true),(approver_only,org,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(actor,org,true),(approver_only,org,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(iss,'actor',actor,true),(iss,'approver-only',approver_only,true);
 INSERT INTO control.enrollment_approver_grants(account_id,organization_id) VALUES(actor,org),(approver_only,org);
 INSERT INTO control.enrollment_activator_grants(account_id,organization_id) VALUES(actor,org);
 actor_session:=control.issue_customer_session(iss,'actor','device',org, date_trunc('second',transaction_timestamp()));
 IF actor_session IS NULL OR control.issue_customer_session(iss,'approver-only','device',org, date_trunc('second',transaction_timestamp())) IS NULL THEN
  RAISE EXCEPTION 'Activation actor fixture failed'; END IF;
 IF NOT control.approve_customer_enrollment(req,org,iss,'actor','device',iss,'target')
 OR NOT control.approve_customer_enrollment(pending,org,iss,'actor','device',iss,'pending')
 OR NOT control.approve_customer_enrollment(cancelled,org,iss,'actor','device',iss,'cancelled')
 OR NOT control.cancel_customer_enrollment(cancelled,org,iss,'actor','device')
 OR NOT control.approve_customer_enrollment(partial_req,org,iss,'actor','device',iss,'partial') THEN
  RAISE EXCEPTION 'Approval fixture failed'; END IF;
 account:=control.stage_customer_enrollment(req,org,iss,'target');
 partial_account:=control.stage_customer_enrollment(partial_req,org,iss,'partial');
 IF account IS NULL OR partial_account IS NULL THEN RAISE EXCEPTION 'Staging fixture failed'; END IF;
 UPDATE control.organization_memberships SET is_active=true WHERE account_id=partial_account;
 -- Simulate an expired staged request without sleeping or altering real data.
 expired_account:=gen_random_uuid();
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(expired_account,org,false);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(expired_account,org,false);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(iss,'expired',expired_account,false);
 INSERT INTO control.approved_enrollments(request_id,organization_id,approved_by,approved_at,expires_at,
 target_issuer,target_subject,approved_session_id,staged_at,account_id,issuer,subject)
 VALUES(expired,org,actor,clock_timestamp()-interval '2 days',clock_timestamp()-interval '1 day',
 iss,'expired',actor_session,clock_timestamp()-interval '36 hours',expired_account,iss,'expired');
 INSERT INTO control.approved_enrollments(request_id,organization_id,approved_by,approved_at,expires_at,target_issuer,target_subject)
 VALUES(legacy,org,actor,clock_timestamp(),clock_timestamp()+interval '1 day',iss,'legacy');
 IF has_function_privilege('platform_runtime','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_enrollment_writer','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_session_writer','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_activation_fixture','control.stage_customer_enrollment(uuid,uuid,text,text)','EXECUTE')
 OR has_function_privilege('platform_activation_fixture','control.issue_customer_session(text,text,text,uuid,timestamptz)','EXECUTE')
 OR has_table_privilege('platform_activation_fixture','control.identity_accounts','UPDATE')
 OR has_table_privilege('platform_activation_fixture','control.approved_enrollments','UPDATE')
 OR has_table_privilege('platform_activation_fixture','control.enrollment_activator_grants','INSERT')
 THEN RAISE EXCEPTION 'Activation privileges not isolated'; END IF;
 SET LOCAL ROLE platform_activation_fixture;
 IF control.activate_customer_enrollment(req,org,iss,'approver-only','device')
 OR control.activate_customer_enrollment(req,foreign_org,iss,'actor','device')
 OR control.activate_customer_enrollment(req,org,iss,'actor','unknown')
 OR control.activate_customer_enrollment(pending,org,iss,'actor','device')
 OR control.activate_customer_enrollment(cancelled,org,iss,'actor','device')
 OR control.activate_customer_enrollment(expired,org,iss,'actor','device')
 OR control.activate_customer_enrollment(legacy,org,iss,'actor','device')
 OR control.activate_customer_enrollment(partial_req,org,iss,'actor','device')
 THEN RAISE EXCEPTION 'Invalid activation accepted'; END IF;
 RESET ROLE;
 DELETE FROM control.enrollment_activator_grants WHERE account_id=actor AND organization_id=org;
 SET LOCAL ROLE platform_activation_fixture;
 IF control.activate_customer_enrollment(req,org,iss,'actor','device') THEN RAISE EXCEPTION 'Revoked activation grant accepted'; END IF;
 RESET ROLE;
 IF EXISTS (SELECT 1 FROM control.approved_enrollments WHERE organization_id=org AND activated_at IS NOT NULL)
 OR EXISTS (SELECT 1 FROM control.identity_accounts WHERE id=account AND is_active)
 THEN RAISE EXCEPTION 'Denied activation left writes'; END IF;
 INSERT INTO control.enrollment_activator_grants(account_id,organization_id) VALUES(actor,org);
 SET LOCAL ROLE platform_activation_fixture;
 IF NOT control.activate_customer_enrollment(req,org,iss,'actor','device') THEN RAISE EXCEPTION 'Activation failed'; END IF;
 RESET ROLE;
 SELECT activated_at INTO activation_time FROM control.approved_enrollments WHERE request_id=req;
 SET LOCAL ROLE platform_activation_fixture;
 IF NOT control.activate_customer_enrollment(req,org,iss,'actor','device') THEN RAISE EXCEPTION 'Activation retry failed'; END IF;
 RESET ROLE;
 IF NOT EXISTS (SELECT 1 FROM control.identity_accounts WHERE id=account AND organization_id=org AND is_active)
 OR NOT EXISTS (SELECT 1 FROM control.organization_memberships WHERE account_id=account AND organization_id=org AND is_active)
 OR NOT EXISTS (SELECT 1 FROM control.external_identities WHERE account_id=account AND issuer=iss AND subject='target' AND is_active)
 OR NOT EXISTS (SELECT 1 FROM control.approved_enrollments WHERE request_id=req AND activated_at=activation_time
 AND activated_by=actor AND activated_session_id=actor_session)
 OR (SELECT count(*) FROM control.account_state_audit WHERE account_id=account)<>1
 OR EXISTS (SELECT 1 FROM control.customer_sessions WHERE account_id=account)
 THEN RAISE EXCEPTION 'Atomic activation state or audit mismatch'; END IF;
 UPDATE control.identity_accounts SET is_active=false WHERE id=account;
 SET LOCAL ROLE platform_activation_fixture;
 IF control.activate_customer_enrollment(req,org,iss,'actor','device') THEN RAISE EXCEPTION 'Activation revived suspended account'; END IF;
 RESET ROLE;
 UPDATE control.identity_accounts SET is_active=false WHERE id=actor;
 UPDATE control.identity_accounts SET is_active=true WHERE id=actor;
 SET LOCAL ROLE platform_activation_fixture;
 IF control.activate_customer_enrollment(req,org,iss,'actor','device') THEN RAISE EXCEPTION 'Revoked actor session accepted'; END IF;
 RESET ROLE;
 IF EXISTS (SELECT 1 FROM control.identity_accounts WHERE id=account AND is_active)
 OR (SELECT count(*) FROM control.approved_enrollments WHERE organization_id=org AND activated_at IS NOT NULL)<>1
 THEN RAISE EXCEPTION 'Terminal activation state changed'; END IF;
END
$test$;
ROLLBACK;
