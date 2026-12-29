-- Rollback-only: verified target proof does not grant local activation.
BEGIN;
CREATE ROLE platform_target_login_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_target_login_fixture;
GRANT EXECUTE ON FUNCTION control.resolve_verified_target_nonce(uuid,uuid,text,text,text,timestamptz),
 control.record_verified_target_login(uuid,uuid,text,text,text,timestamptz,uuid,uuid) TO platform_target_login_fixture;
DO $test$
DECLARE
 org uuid:=gen_random_uuid(); actor uuid:=gen_random_uuid(); req uuid:=gen_random_uuid(); stranded uuid:=gen_random_uuid();
 nonce uuid; nonce2 uuid; v_subject uuid:=gen_random_uuid(); v_subject2 uuid:=gen_random_uuid();
 v_credential uuid:=gen_random_uuid(); v_credential2 uuid:=gen_random_uuid(); v_session uuid; v_account uuid;
 digest bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 digest2 bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 verifier uuid:=gen_random_uuid(); verifier_session uuid; evidence_time timestamptz; started_time timestamptz; target_auth timestamptz; iss text:='https://initial-write.invalid';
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
 IF NOT control.claim_credential_setup_authorization(req,org,iss,'actor','device',nonce,v_subject,digest)
 OR NOT control.claim_credential_setup_authorization(stranded,org,iss,'actor','device',nonce2,v_subject2,digest2)
 OR NOT control.begin_initial_credential_write(req,org,iss,'actor','device',nonce,v_subject,digest)
 OR NOT control.begin_initial_credential_write(stranded,org,iss,'actor','device',nonce2,v_subject2,digest2)
 OR NOT control.observe_initial_credential_write(req,org,iss,'actor','device',nonce,v_subject,digest,v_credential)
 THEN RAISE EXCEPTION 'Handoff prerequisite setup failed'; END IF;
 IF NOT control.issue_recipient_handoff(req,org,iss,'actor','device',nonce,v_subject,v_credential,digest)
 OR NOT control.confirm_recipient_handoff(req,org,iss,'actor','device',nonce,v_subject,v_credential,digest)
 THEN RAISE EXCEPTION 'Independent handoff prerequisite failed'; END IF;
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(verifier,org,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(verifier,org,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(iss,'verifier',verifier,true);
 INSERT INTO control.enrollment_approver_grants(account_id,organization_id) VALUES(verifier,org);
 verifier_session:=control.issue_customer_session(iss,'verifier','device',org, date_trunc('second',transaction_timestamp()));
 IF verifier_session IS NULL THEN RAISE EXCEPTION 'Missing verifier session'; END IF;
 INSERT INTO control.enrollment_handoff_verifier_grants(account_id,organization_id) VALUES(verifier,org),(actor,org);
 IF control.issue_customer_session(iss,'verifier','second-device',org, date_trunc('second',transaction_timestamp())) IS NULL THEN RAISE EXCEPTION 'Missing second verifier session'; END IF;
 IF control.resolve_recipient_password_nonce(req,org,iss,'verifier','device') IS NOT NULL
 OR control.begin_recipient_password_setup(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Unattested recipient setup accepted'; END IF;
 IF NOT control.attest_independent_handoff(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Attestation setup failed'; END IF;
 IF NOT control.begin_recipient_password_setup(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Password setup dispatch failed'; END IF;
 INSERT INTO control.enrollment_activator_grants(account_id,organization_id) VALUES(verifier,org);
 IF control.resolve_provider_enablement_nonce(req,org,iss,'verifier','device') IS NOT NULL
 OR control.begin_provider_enablement(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Unobserved password setup accepted'; END IF;
 IF NOT control.observe_recipient_password_setup(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Password setup observation failed'; END IF;
 DELETE FROM control.enrollment_activator_grants WHERE account_id=verifier AND organization_id=org;
 IF control.resolve_provider_enablement_nonce(req,org,iss,'verifier','device') IS NOT NULL
 THEN RAISE EXCEPTION 'Missing activator grant accepted'; END IF;
 INSERT INTO control.enrollment_activator_grants(account_id,organization_id) VALUES(verifier,org);
 IF NOT control.begin_provider_enablement(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Enablement dispatch failed'; END IF;
 target_auth:=date_trunc('second',clock_timestamp());
 IF control.resolve_verified_target_nonce(req,org,iss,v_subject::text,'target-device',target_auth) IS NOT NULL
 THEN RAISE EXCEPTION 'Unobserved enablement accepted'; END IF;
 IF NOT control.observe_provider_enablement(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Enablement observation failed'; END IF;
 target_auth:=date_trunc('second',clock_timestamp());
 IF NOT control.record_provider_logout(iss,v_subject::text,'logged-out-device')
 THEN RAISE EXCEPTION 'Logout barrier setup failed'; END IF;
 IF has_function_privilege('platform_runtime','control.record_verified_target_login(uuid,uuid,text,text,text,timestamptz,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_session_writer','control.record_verified_target_login(uuid,uuid,text,text,text,timestamptz,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_target_login_fixture','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_target_login_fixture','control.issue_customer_session(text,text,text,uuid,timestamptz)','EXECUTE')
 OR has_table_privilege('platform_target_login_fixture','control.verified_target_logins','UPDATE')
 THEN RAISE EXCEPTION 'Target proof privilege boundary failed'; END IF;
 SET LOCAL ROLE platform_target_login_fixture;
 IF control.resolve_verified_target_nonce(req,org,iss,'actor','device',target_auth) IS NOT NULL
 OR control.resolve_verified_target_nonce(req,org,iss,'verifier','device',target_auth) IS NOT NULL
 OR control.resolve_verified_target_nonce(req,gen_random_uuid(),iss,v_subject::text,'target-device',target_auth) IS NOT NULL
 OR control.resolve_verified_target_nonce(req,org,iss,v_subject::text,'logged-out-device',target_auth) IS NOT NULL
 OR control.resolve_verified_target_nonce(req,org,iss,v_subject::text,'target-device',target_auth-interval '6 minutes') IS NOT NULL
 OR control.resolve_verified_target_nonce(req,org,iss,v_subject::text,'target-device',target_auth+interval '1 minute') IS NOT NULL
 OR control.record_verified_target_login(req,org,iss,v_subject::text,'target-device',target_auth,nonce2,v_credential)
 OR control.record_verified_target_login(req,org,iss,v_subject::text,'target-device',target_auth,nonce,v_credential2)
 THEN RAISE EXCEPTION 'Invalid target proof accepted'; END IF;
 IF control.resolve_verified_target_nonce(req,org,iss,v_subject::text,'target-device',target_auth) IS DISTINCT FROM nonce
 OR NOT control.record_verified_target_login(req,org,iss,v_subject::text,'target-device',target_auth,nonce,v_credential)
 THEN RAISE EXCEPTION 'Valid target proof failed'; END IF;
 RESET ROLE;
 SELECT observed_at INTO evidence_time FROM control.verified_target_logins WHERE request_id=req;
 SET LOCAL ROLE platform_target_login_fixture;
 IF control.record_verified_target_login(req,org,iss,v_subject::text,'target-device',target_auth,nonce,v_credential)
 OR control.record_verified_target_login(req,org,iss,v_subject::text,'another-device',target_auth,nonce,v_credential)
 THEN RAISE EXCEPTION 'Target proof replay accepted'; END IF;
 RESET ROLE;
 IF evidence_time IS NULL OR NOT EXISTS(SELECT 1 FROM control.verified_target_logins WHERE request_id=req
 AND observed_at=evidence_time AND authenticated_at=target_auth AND provider_session_id='target-device' AND credential_id=v_credential)
 OR control.activate_customer_enrollment(req,org,iss,'verifier','device')
 OR control.issue_customer_session(iss,v_subject::text,'target-device',org, date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR EXISTS(SELECT 1 FROM control.identity_accounts WHERE id=v_account AND is_active)
 THEN RAISE EXCEPTION 'Target proof audit or inactive boundary failed'; END IF;
 DELETE FROM control.enrollment_activator_grants WHERE account_id=verifier AND organization_id=org;
 SET LOCAL ROLE platform_target_login_fixture;
 IF control.resolve_verified_target_nonce(req,org,iss,v_subject::text,'target-device',target_auth) IS NOT NULL
 THEN RAISE EXCEPTION 'Revoked activation grant accepted'; END IF;
 RESET ROLE;
END
$test$;
ROLLBACK;
