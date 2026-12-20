-- Rollback-only: supervised handoff challenge bound to exact observed credential.
BEGIN;
CREATE ROLE platform_handoff_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_handoff_fixture;
GRANT EXECUTE ON FUNCTION control.resolve_recipient_handoff_nonce(uuid,uuid,text,text,text),
 control.issue_recipient_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid,bytea),
 control.confirm_recipient_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid,bytea) TO platform_handoff_fixture;
DO $test$
DECLARE
 org uuid:=gen_random_uuid(); actor uuid:=gen_random_uuid(); req uuid:=gen_random_uuid(); stranded uuid:=gen_random_uuid();
 nonce uuid; nonce2 uuid; v_subject uuid:=gen_random_uuid(); v_subject2 uuid:=gen_random_uuid();
 v_credential uuid:=gen_random_uuid(); v_credential2 uuid:=gen_random_uuid(); v_session uuid; v_account uuid;
 digest bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 digest2 bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 issued timestamptz; confirmed timestamptz; iss text:='https://initial-write.invalid';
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
 IF has_function_privilege('platform_runtime','control.issue_recipient_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid,bytea)','EXECUTE')
 OR has_function_privilege('platform_enrollment_writer','control.confirm_recipient_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid,bytea)','EXECUTE')
 OR has_function_privilege('platform_handoff_fixture','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_table_privilege('platform_handoff_fixture','control.recipient_handoff_challenges','SELECT')
 OR has_table_privilege('platform_handoff_fixture','control.recipient_handoff_challenges','UPDATE')
 THEN RAISE EXCEPTION 'Handoff privilege boundary failed'; END IF;
 SET LOCAL ROLE platform_handoff_fixture;
 IF control.resolve_recipient_handoff_nonce(stranded,org,iss,'actor','device') IS NOT NULL
 OR control.resolve_recipient_handoff_nonce(req,gen_random_uuid(),iss,'actor','device') IS NOT NULL
 OR control.issue_recipient_handoff(req,org,iss,'actor','device',nonce,v_subject,gen_random_uuid(),digest)
 OR control.issue_recipient_handoff(req,org,iss,'actor','device',nonce2,v_subject,v_credential,digest)
 OR control.confirm_recipient_handoff(req,org,iss,'actor','device',nonce,v_subject,v_credential,digest)
 THEN RAISE EXCEPTION 'Invalid handoff accepted'; END IF;
 IF NOT control.issue_recipient_handoff(req,org,iss,'actor','device',nonce,v_subject,v_credential,digest)
 THEN RAISE EXCEPTION 'Handoff issue failed'; END IF;
 RESET ROLE;
 SELECT issued_at INTO issued FROM control.recipient_handoff_challenges WHERE request_id=req;
 SET LOCAL ROLE platform_handoff_fixture;
 IF control.issue_recipient_handoff(req,org,iss,'actor','device',nonce,v_subject,v_credential,digest2)
 OR control.confirm_recipient_handoff(req,org,iss,'actor','device',nonce,v_subject,v_credential,digest2)
 OR control.confirm_recipient_handoff(req,org,iss,'actor','other-device',nonce,v_subject,v_credential,digest)
 OR NOT control.confirm_recipient_handoff(req,org,iss,'actor','device',nonce,v_subject,v_credential,digest)
 THEN RAISE EXCEPTION 'Handoff confirmation binding failed'; END IF;
 RESET ROLE;
 SELECT confirmed_at INTO confirmed FROM control.recipient_handoff_challenges WHERE request_id=req;
 -- Synthetic expiration: the previously stranded request now has a distinct
 -- positive observation, but its challenge is no longer within its lifetime.
 IF NOT control.observe_initial_credential_write(stranded,org,iss,'actor','device',nonce2,v_subject2,digest2,v_credential2)
 THEN RAISE EXCEPTION 'Expired handoff fixture setup failed'; END IF;
 INSERT INTO control.recipient_handoff_challenges(request_id,challenge_digest,issued_at,expires_at,issued_session_id)
 VALUES(stranded,digest2,clock_timestamp()-interval '16 minutes',clock_timestamp()-interval '2 minutes',v_session);
 SET LOCAL ROLE platform_handoff_fixture;
 IF control.confirm_recipient_handoff(stranded,org,iss,'actor','device',nonce2,v_subject2,
    v_credential2,digest2)
 THEN RAISE EXCEPTION 'Expired handoff accepted'; END IF;
 IF control.confirm_recipient_handoff(req,org,iss,'actor','device',nonce,v_subject,v_credential,digest)
 OR control.issue_recipient_handoff(req,org,iss,'actor','device',nonce,v_subject,v_credential,digest)
 THEN RAISE EXCEPTION 'Handoff replay accepted'; END IF;
 RESET ROLE;
 IF confirmed IS NULL OR NOT EXISTS(SELECT 1 FROM control.recipient_handoff_challenges h
 JOIN control.provider_enrollment_reservations r ON r.request_id=h.request_id
 WHERE h.request_id=req AND h.issued_at=issued AND h.confirmed_at=confirmed AND h.challenge_digest=digest
 AND h.issued_session_id=v_session AND h.confirmed_session_id=v_session AND h.expires_at<=r.expires_at)
 OR control.activate_customer_enrollment(req,org,iss,'actor','device')
 OR control.issue_customer_session(iss,v_subject::text,'target-device',org, date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR EXISTS(SELECT 1 FROM control.identity_accounts WHERE id=v_account AND is_active)
 THEN RAISE EXCEPTION 'Handoff audit or inactive boundary failed'; END IF;
 UPDATE control.identity_accounts SET is_active=false WHERE id=actor;
 UPDATE control.identity_accounts SET is_active=true WHERE id=actor;
 SET LOCAL ROLE platform_handoff_fixture;
 IF control.resolve_recipient_handoff_nonce(req,org,iss,'actor','device') IS NOT NULL
 THEN RAISE EXCEPTION 'Revoked session accepted'; END IF;
 RESET ROLE;
END
$test$;
ROLLBACK;
