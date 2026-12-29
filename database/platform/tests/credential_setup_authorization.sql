-- Rollback-only: one-time digest issue and claim; never issue a login credential.
BEGIN;
CREATE ROLE platform_credential_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_credential_fixture;
GRANT EXECUTE ON FUNCTION control.resolve_credential_setup_nonce(uuid,uuid,text,text,text),
 control.issue_credential_setup_authorization(uuid,uuid,text,text,text,uuid,uuid,bytea),
 control.claim_credential_setup_authorization(uuid,uuid,text,text,text,uuid,uuid,bytea) TO platform_credential_fixture;
DO $test$
DECLARE
 org uuid:=gen_random_uuid(); foreign_org uuid:=gen_random_uuid();
 actor uuid:=gen_random_uuid(); req uuid:=gen_random_uuid(); pending_req uuid:=gen_random_uuid();
 expired_req uuid:=gen_random_uuid(); nonce uuid; pending_nonce uuid; expired_nonce uuid;
 v_subject uuid:=gen_random_uuid(); expired_subject uuid:=gen_random_uuid(); v_session uuid; v_account uuid;
 digest bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 wrong_digest bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 expired_digest bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 original_issue timestamptz; original_expiry timestamptz; original_claim timestamptz;
 iss text:='https://credential-setup.invalid';
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(org,'Credential setup fixture','restaurant','active','USD','UTC','en'),
       (foreign_org,'Other fixture','restaurant','active','USD','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(actor,org,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(actor,org,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(iss,'actor',actor,true);
 INSERT INTO control.enrollment_approver_grants(account_id,organization_id) VALUES(actor,org);
 INSERT INTO control.enrollment_activator_grants(account_id,organization_id) VALUES(actor,org);
 v_session:=control.issue_customer_session(iss,'actor','device',org, date_trunc('second',transaction_timestamp()));
 IF v_session IS NULL THEN RAISE EXCEPTION 'Missing fixture actor session'; END IF;
 nonce:=control.reserve_provider_enrollment(req,org,iss,'actor','device');
 pending_nonce:=control.reserve_provider_enrollment(pending_req,org,iss,'actor','device');
 expired_nonce:=control.reserve_provider_enrollment(expired_req,org,iss,'actor','device');
 IF nonce IS NULL OR pending_nonce IS NULL OR expired_nonce IS NULL
 OR NOT control.bind_provider_enrollment(req,org,iss,'actor','device',nonce,v_subject)
 OR NOT control.bind_provider_enrollment(expired_req,org,iss,'actor','device',expired_nonce,expired_subject)
 THEN RAISE EXCEPTION 'Credential fixture reservation setup failed'; END IF;
 IF control.resolve_credential_setup_nonce(req,org,iss,'actor','device') IS NOT NULL
 OR control.issue_credential_setup_authorization(req,org,iss,'actor','device',nonce,v_subject,digest)
 THEN RAISE EXCEPTION 'Unstaged target accepted'; END IF;
 v_account:=control.stage_reserved_provider_enrollment(req,org,iss,'actor','device',nonce,v_subject);
 IF v_account IS NULL OR control.stage_reserved_provider_enrollment(expired_req,org,iss,'actor','device',expired_nonce,expired_subject) IS NULL
 THEN RAISE EXCEPTION 'Credential fixture staging failed'; END IF;
 -- Synthetic expired authorization; does not change the original reservation deadline.
 INSERT INTO control.credential_setup_authorizations(request_id,token_digest,issued_at,expires_at,issued_session_id)
 VALUES(expired_req,expired_digest,clock_timestamp()-interval '16 minutes',clock_timestamp()-interval '2 minutes',v_session);
 IF has_function_privilege('platform_runtime','control.resolve_credential_setup_nonce(uuid,uuid,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_enrollment_writer','control.issue_credential_setup_authorization(uuid,uuid,text,text,text,uuid,uuid,bytea)','EXECUTE')
 OR has_function_privilege('platform_session_writer','control.claim_credential_setup_authorization(uuid,uuid,text,text,text,uuid,uuid,bytea)','EXECUTE')
 OR has_function_privilege('platform_credential_fixture','control.stage_reserved_provider_enrollment(uuid,uuid,text,text,text,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_credential_fixture','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_table_privilege('platform_credential_fixture','control.credential_setup_authorizations','SELECT')
 OR has_table_privilege('platform_credential_fixture','control.credential_setup_authorizations','UPDATE')
 THEN RAISE EXCEPTION 'Credential privilege boundary failed'; END IF;
 SET LOCAL ROLE platform_credential_fixture;
 IF control.resolve_credential_setup_nonce(req,foreign_org,iss,'actor','device') IS NOT NULL
 OR control.resolve_credential_setup_nonce(pending_req,org,iss,'actor','device') IS NOT NULL
 OR control.resolve_credential_setup_nonce(req,org,iss,'actor','unknown') IS NOT NULL
 OR control.issue_credential_setup_authorization(req,org,iss,'actor','device',pending_nonce,v_subject,digest)
 OR control.issue_credential_setup_authorization(req,org,iss,'actor','device',nonce,expired_subject,digest)
 OR control.issue_credential_setup_authorization(req,org,iss,'actor','device',nonce,v_subject,decode('00','hex'))
 OR control.claim_credential_setup_authorization(req,org,iss,'actor','device',nonce,v_subject,digest)
 OR control.claim_credential_setup_authorization(expired_req,org,iss,'actor','device',expired_nonce,expired_subject,expired_digest)
 OR control.issue_credential_setup_authorization(expired_req,org,iss,'actor','device',expired_nonce,expired_subject,wrong_digest)
 THEN RAISE EXCEPTION 'Invalid or expired credential authorization accepted'; END IF;
 IF control.resolve_credential_setup_nonce(req,org,iss,'actor','device') IS DISTINCT FROM nonce
 OR NOT control.issue_credential_setup_authorization(req,org,iss,'actor','device',nonce,v_subject,digest)
 THEN RAISE EXCEPTION 'Authorization issue failed'; END IF;
 RESET ROLE;
 SELECT issued_at,expires_at INTO original_issue,original_expiry FROM control.credential_setup_authorizations WHERE request_id=req;
 SET LOCAL ROLE platform_credential_fixture;
 IF control.issue_credential_setup_authorization(req,org,iss,'actor','device',nonce,v_subject,wrong_digest)
 OR control.claim_credential_setup_authorization(req,org,iss,'actor','device',nonce,v_subject,wrong_digest)
 OR NOT control.claim_credential_setup_authorization(req,org,iss,'actor','device',nonce,v_subject,digest)
 THEN RAISE EXCEPTION 'Duplicate issue or incorrect claim accepted, or correct claim refused'; END IF;
 RESET ROLE;
 SELECT claimed_at INTO original_claim FROM control.credential_setup_authorizations WHERE request_id=req;
 SET LOCAL ROLE platform_credential_fixture;
 IF control.claim_credential_setup_authorization(req,org,iss,'actor','device',nonce,v_subject,digest)
 OR control.issue_credential_setup_authorization(req,org,iss,'actor','device',nonce,v_subject,digest)
 THEN RAISE EXCEPTION 'Claim replay or reissue accepted'; END IF;
 RESET ROLE;
 IF original_claim IS NULL OR NOT EXISTS(SELECT 1 FROM control.credential_setup_authorizations t
 JOIN control.provider_enrollment_reservations r ON r.request_id=t.request_id
 WHERE t.request_id=req AND t.token_digest=digest AND t.issued_at=original_issue AND t.expires_at=original_expiry
 AND t.expires_at<=r.expires_at AND t.claimed_at=original_claim
 AND t.issued_session_id=v_session AND t.claimed_session_id=v_session)
 OR control.activate_customer_enrollment(req,org,iss,'actor','device')
 OR control.issue_customer_session(iss,v_subject::text,'target-device',org, date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR EXISTS(SELECT 1 FROM control.identity_accounts WHERE id=v_account AND is_active)
 THEN RAISE EXCEPTION 'Credential setup evidence or inactive boundary failed'; END IF;
 UPDATE control.identity_accounts SET is_active=false WHERE id=actor;
 UPDATE control.identity_accounts SET is_active=true WHERE id=actor;
 SET LOCAL ROLE platform_credential_fixture;
 IF control.resolve_credential_setup_nonce(req,org,iss,'actor','device') IS NOT NULL
 THEN RAISE EXCEPTION 'Revoked session accepted'; END IF;
 RESET ROLE;
END
$test$;
ROLLBACK;
