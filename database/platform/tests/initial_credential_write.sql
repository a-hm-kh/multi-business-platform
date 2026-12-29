-- Rollback-only: dispatch is one-shot even without a positive observation.
BEGIN;
CREATE ROLE platform_initial_write_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_initial_write_fixture;
GRANT EXECUTE ON FUNCTION control.begin_initial_credential_write(uuid,uuid,text,text,text,uuid,uuid,bytea),
 control.observe_initial_credential_write(uuid,uuid,text,text,text,uuid,uuid,bytea,uuid) TO platform_initial_write_fixture;
DO $test$
DECLARE
 org uuid:=gen_random_uuid(); actor uuid:=gen_random_uuid(); req uuid:=gen_random_uuid(); stranded uuid:=gen_random_uuid();
 nonce uuid; nonce2 uuid; v_subject uuid:=gen_random_uuid(); v_subject2 uuid:=gen_random_uuid();
 v_credential uuid:=gen_random_uuid(); v_session uuid; v_account uuid;
 digest bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 digest2 bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 started timestamptz; observed timestamptz; iss text:='https://initial-write.invalid';
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(org,'Initial credential fixture','restaurant','active','USD','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(actor,org,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(actor,org,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(iss,'actor',actor,true);
 INSERT INTO control.enrollment_approver_grants(account_id,organization_id) VALUES(actor,org);
 INSERT INTO control.enrollment_activator_grants(account_id,organization_id) VALUES(actor,org);
 v_session:=control.issue_customer_session(iss,'actor','device',org, date_trunc('second',transaction_timestamp()));
 IF v_session IS NULL OR control.issue_customer_session(iss,'actor','other-device',org, date_trunc('second',transaction_timestamp())) IS NULL
 THEN RAISE EXCEPTION 'Missing actor sessions'; END IF;
 nonce:=control.reserve_provider_enrollment(req,org,iss,'actor','device');
 nonce2:=control.reserve_provider_enrollment(stranded,org,iss,'actor','device');
 IF nonce IS NULL OR nonce2 IS NULL
 OR NOT control.bind_provider_enrollment(req,org,iss,'actor','device',nonce,v_subject)
 OR NOT control.bind_provider_enrollment(stranded,org,iss,'actor','device',nonce2,v_subject2)
 THEN RAISE EXCEPTION 'Reservation setup failed'; END IF;
 v_account:=control.stage_reserved_provider_enrollment(req,org,iss,'actor','device',nonce,v_subject);
 IF v_account IS NULL OR control.stage_reserved_provider_enrollment(stranded,org,iss,'actor','device',nonce2,v_subject2) IS NULL
 OR NOT control.issue_credential_setup_authorization(req,org,iss,'actor','device',nonce,v_subject,digest)
 OR NOT control.issue_credential_setup_authorization(stranded,org,iss,'actor','device',nonce2,v_subject2,digest2)
 THEN RAISE EXCEPTION 'Authorization setup failed'; END IF;
 IF has_function_privilege('platform_runtime','control.begin_initial_credential_write(uuid,uuid,text,text,text,uuid,uuid,bytea)','EXECUTE')
 OR has_function_privilege('platform_enrollment_writer','control.observe_initial_credential_write(uuid,uuid,text,text,text,uuid,uuid,bytea,uuid)','EXECUTE')
 OR has_function_privilege('platform_session_writer','control.begin_initial_credential_write(uuid,uuid,text,text,text,uuid,uuid,bytea)','EXECUTE')
 OR has_function_privilege('platform_initial_write_fixture','control.claim_credential_setup_authorization(uuid,uuid,text,text,text,uuid,uuid,bytea)','EXECUTE')
 OR has_function_privilege('platform_initial_write_fixture','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_table_privilege('platform_initial_write_fixture','control.initial_credential_writes','SELECT')
 OR has_table_privilege('platform_initial_write_fixture','control.initial_credential_writes','UPDATE')
 THEN RAISE EXCEPTION 'Initial write privilege boundary failed'; END IF;
 SET LOCAL ROLE platform_initial_write_fixture;
 IF control.begin_initial_credential_write(req,org,iss,'actor','device',nonce,v_subject,digest)
 OR control.observe_initial_credential_write(req,org,iss,'actor','device',nonce,v_subject,digest,v_credential)
 THEN RAISE EXCEPTION 'Unclaimed authorization accepted'; END IF;
 RESET ROLE;
 IF NOT control.claim_credential_setup_authorization(req,org,iss,'actor','device',nonce,v_subject,digest)
 OR NOT control.claim_credential_setup_authorization(stranded,org,iss,'actor','device',nonce2,v_subject2,digest2)
 THEN RAISE EXCEPTION 'Claim setup failed'; END IF;
 SET LOCAL ROLE platform_initial_write_fixture;
 IF control.begin_initial_credential_write(req,org,iss,'actor','other-device',nonce,v_subject,digest)
 OR control.begin_initial_credential_write(req,org,iss,'actor','device',nonce2,v_subject,digest)
 OR control.begin_initial_credential_write(req,org,iss,'actor','device',nonce,v_subject2,digest)
 OR control.begin_initial_credential_write(req,org,iss,'actor','device',nonce,v_subject,digest2)
 OR control.observe_initial_credential_write(req,org,iss,'actor','device',nonce,v_subject,digest,v_credential)
 THEN RAISE EXCEPTION 'Invalid dispatch or premature observation accepted'; END IF;
 IF NOT control.begin_initial_credential_write(req,org,iss,'actor','device',nonce,v_subject,digest)
 OR NOT control.begin_initial_credential_write(stranded,org,iss,'actor','device',nonce2,v_subject2,digest2)
 THEN RAISE EXCEPTION 'Dispatch intent failed'; END IF;
 RESET ROLE;
 SELECT started_at INTO started FROM control.initial_credential_writes WHERE request_id=req;
 SET LOCAL ROLE platform_initial_write_fixture;
 IF control.begin_initial_credential_write(req,org,iss,'actor','device',nonce,v_subject,digest)
 OR control.begin_initial_credential_write(stranded,org,iss,'actor','device',nonce2,v_subject2,digest2)
 OR control.observe_initial_credential_write(req,org,iss,'actor','other-device',nonce,v_subject,digest,v_credential)
 OR control.observe_initial_credential_write(req,org,iss,'actor','device',nonce,v_subject,digest2,v_credential)
 OR NOT control.observe_initial_credential_write(req,org,iss,'actor','device',nonce,v_subject,digest,v_credential)
 THEN RAISE EXCEPTION 'Dispatch replay or observation binding failed'; END IF;
 RESET ROLE;
 SELECT observed_at INTO observed FROM control.initial_credential_writes WHERE request_id=req;
 SET LOCAL ROLE platform_initial_write_fixture;
 IF control.observe_initial_credential_write(req,org,iss,'actor','device',nonce,v_subject,digest,v_credential)
 OR control.observe_initial_credential_write(stranded,org,iss,'actor','device',nonce2,v_subject2,digest2,v_credential)
 THEN RAISE EXCEPTION 'Observation replay or credential reuse accepted'; END IF;
 RESET ROLE;
 IF observed IS NULL OR NOT EXISTS(SELECT 1 FROM control.initial_credential_writes
 WHERE request_id=req AND started_at=started AND observed_at=observed AND started_session_id=v_session
 AND observed_session_id=v_session AND provider_credential_id=v_credential)
 OR NOT EXISTS(SELECT 1 FROM control.initial_credential_writes WHERE request_id=stranded AND observed_at IS NULL)
 OR control.activate_customer_enrollment(req,org,iss,'actor','device')
 OR control.issue_customer_session(iss,v_subject::text,'target-device',org, date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR EXISTS(SELECT 1 FROM control.identity_accounts WHERE id=v_account AND is_active)
 THEN RAISE EXCEPTION 'Initial write audit or inactive boundary failed'; END IF;
END
$test$;
ROLLBACK;
