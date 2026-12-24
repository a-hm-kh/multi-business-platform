-- Rollback-only: separate verifier identity and capability, immutable audit.
BEGIN;
CREATE ROLE platform_independent_handoff_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_independent_handoff_fixture;
GRANT EXECUTE ON FUNCTION control.resolve_independent_handoff_nonce(uuid,uuid,text,text,text),
 control.attest_independent_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid) TO platform_independent_handoff_fixture;
DO $test$
DECLARE
 org uuid:=gen_random_uuid(); actor uuid:=gen_random_uuid(); req uuid:=gen_random_uuid(); stranded uuid:=gen_random_uuid();
 nonce uuid; nonce2 uuid; v_subject uuid:=gen_random_uuid(); v_subject2 uuid:=gen_random_uuid();
 v_credential uuid:=gen_random_uuid(); v_credential2 uuid:=gen_random_uuid(); v_session uuid; v_account uuid;
 digest bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 digest2 bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 verifier uuid:=gen_random_uuid(); verifier_session uuid; evidence_time timestamptz; iss text:='https://initial-write.invalid';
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
 IF has_function_privilege('platform_runtime','control.attest_independent_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_enrollment_writer','control.attest_independent_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_session_writer','control.resolve_independent_handoff_nonce(uuid,uuid,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_independent_handoff_fixture','control.confirm_recipient_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid,bytea)','EXECUTE')
 OR has_function_privilege('platform_independent_handoff_fixture','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_table_privilege('platform_independent_handoff_fixture','control.independent_handoff_attestations','UPDATE')
 OR has_table_privilege('platform_independent_handoff_fixture','control.enrollment_handoff_verifier_grants','INSERT')
 THEN RAISE EXCEPTION 'Independent handoff privileges failed'; END IF;
 SET LOCAL ROLE platform_independent_handoff_fixture;
 IF control.resolve_independent_handoff_nonce(req,org,iss,'verifier','device') IS NOT NULL
 THEN RAISE EXCEPTION 'Verifier without grant accepted'; END IF;
 RESET ROLE;
 INSERT INTO control.enrollment_handoff_verifier_grants(account_id,organization_id) VALUES(verifier,org),(actor,org);
 SET LOCAL ROLE platform_independent_handoff_fixture;
 IF control.resolve_independent_handoff_nonce(req,org,iss,'actor','device') IS NOT NULL
 OR control.resolve_independent_handoff_nonce(req,org,iss,'actor','other-device') IS NOT NULL
 OR control.resolve_independent_handoff_nonce(req,gen_random_uuid(),iss,'verifier','device') IS NOT NULL
 OR control.resolve_independent_handoff_nonce(stranded,org,iss,'verifier','device') IS NOT NULL
 OR control.attest_independent_handoff(req,org,iss,'verifier','device',nonce2,v_subject,v_credential)
 OR control.attest_independent_handoff(req,org,iss,'verifier','device',nonce,v_subject2,v_credential)
 OR control.attest_independent_handoff(req,org,iss,'verifier','device',nonce,v_subject,v_credential2)
 THEN RAISE EXCEPTION 'Invalid independent attestation accepted'; END IF;
 IF control.resolve_independent_handoff_nonce(req,org,iss,'verifier','device') IS DISTINCT FROM nonce
 OR NOT control.attest_independent_handoff(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Valid independent attestation failed'; END IF;
 RESET ROLE;
 SELECT attested_at INTO evidence_time FROM control.independent_handoff_attestations WHERE request_id=req;
 SET LOCAL ROLE platform_independent_handoff_fixture;
 IF control.attest_independent_handoff(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Independent attestation replay accepted'; END IF;
 RESET ROLE;
 IF evidence_time IS NULL OR NOT EXISTS(SELECT 1 FROM control.independent_handoff_attestations
 WHERE request_id=req AND organization_id=org AND verifier_account_id=verifier AND verifier_session_id=verifier_session
 AND credential_id=v_credential AND attested_at=evidence_time)
 OR control.activate_customer_enrollment(req,org,iss,'actor','device')
 OR control.issue_customer_session(iss,v_subject::text,'target-device',org, date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR EXISTS(SELECT 1 FROM control.identity_accounts WHERE id=v_account AND is_active)
 THEN RAISE EXCEPTION 'Attestation audit or inactive boundary failed'; END IF;
 DELETE FROM control.enrollment_handoff_verifier_grants WHERE account_id=verifier AND organization_id=org;
 SET LOCAL ROLE platform_independent_handoff_fixture;
 IF control.resolve_independent_handoff_nonce(req,org,iss,'verifier','device') IS NOT NULL
 THEN RAISE EXCEPTION 'Revoked verifier grant accepted'; END IF;
 RESET ROLE;
 INSERT INTO control.enrollment_handoff_verifier_grants(account_id,organization_id) VALUES(verifier,org);
 UPDATE control.identity_accounts SET is_active=false WHERE id=actor;
 UPDATE control.identity_accounts SET is_active=true WHERE id=actor;
 SET LOCAL ROLE platform_independent_handoff_fixture;
 IF control.resolve_independent_handoff_nonce(req,org,iss,'verifier','device') IS NOT NULL
 THEN RAISE EXCEPTION 'Revoked original session accepted'; END IF;
 RESET ROLE;
END
$test$;
ROLLBACK;
