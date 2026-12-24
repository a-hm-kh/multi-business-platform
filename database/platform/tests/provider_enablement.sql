-- Rollback-only: provider enablement is gated, never local activation.
BEGIN;
CREATE ROLE platform_enablement_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_enablement_fixture;
CREATE ROLE platform_expired_enablement_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_expired_enablement_fixture;
GRANT EXECUTE ON FUNCTION control.claim_expired_enablement(text),
 control.observe_expired_enablement_disabled(uuid,uuid,text,uuid,uuid,uuid,uuid) TO platform_expired_enablement_fixture;
GRANT EXECUTE ON FUNCTION control.resolve_provider_enablement_nonce(uuid,uuid,text,text,text),
 control.begin_provider_enablement(uuid,uuid,text,text,text,uuid,uuid,uuid),
 control.observe_provider_enablement(uuid,uuid,text,text,text,uuid,uuid,uuid) TO platform_enablement_fixture;
DO $test$
DECLARE
 org uuid:=gen_random_uuid(); actor uuid:=gen_random_uuid(); req uuid:=gen_random_uuid(); stranded uuid:=gen_random_uuid();
 nonce uuid; nonce2 uuid; v_subject uuid:=gen_random_uuid(); v_subject2 uuid:=gen_random_uuid();
 v_credential uuid:=gen_random_uuid(); v_credential2 uuid:=gen_random_uuid(); v_session uuid; v_account uuid;
 digest bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 digest2 bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 verifier uuid:=gen_random_uuid(); verifier_session uuid; evidence_time timestamptz; started_time timestamptz; iss text:='https://initial-write.invalid/realms/business'; claimed record;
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
 IF has_function_privilege('platform_runtime','control.begin_provider_enablement(uuid,uuid,text,text,text,uuid,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_enrollment_writer','control.observe_provider_enablement(uuid,uuid,text,text,text,uuid,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_enablement_fixture','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_table_privilege('platform_enablement_fixture','control.provider_enablements','UPDATE')
 THEN RAISE EXCEPTION 'Enablement privilege boundary failed'; END IF;
 SET LOCAL ROLE platform_enablement_fixture;
 IF control.resolve_provider_enablement_nonce(req,org,iss,'actor','device') IS NOT NULL
 OR control.resolve_provider_enablement_nonce(req,org,iss,'verifier','second-device') IS NOT NULL
 OR control.resolve_provider_enablement_nonce(req,gen_random_uuid(),iss,'verifier','device') IS NOT NULL
 OR control.begin_provider_enablement(req,org,iss,'verifier','device',nonce2,v_subject,v_credential)
 OR control.begin_provider_enablement(req,org,iss,'verifier','device',nonce,v_subject2,v_credential)
 OR control.begin_provider_enablement(req,org,iss,'verifier','device',nonce,v_subject,v_credential2)
 OR control.observe_provider_enablement(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Invalid enablement accepted'; END IF;
 IF NOT control.begin_provider_enablement(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Enablement dispatch failed'; END IF;
 RESET ROLE;
 SELECT started_at INTO started_time FROM control.provider_enablements WHERE request_id=req;
 SET LOCAL ROLE platform_enablement_fixture;
 IF control.begin_provider_enablement(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 OR control.observe_provider_enablement(req,org,iss,'verifier','second-device',nonce,v_subject,v_credential)
 OR NOT control.observe_provider_enablement(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Enablement replay or observation binding failed'; END IF;
 RESET ROLE;
 SELECT observed_at INTO evidence_time FROM control.provider_enablements WHERE request_id=req;
 SET LOCAL ROLE platform_enablement_fixture;
 IF control.observe_provider_enablement(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 OR control.begin_provider_enablement(req,org,iss,'verifier','device',nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Enablement replay accepted'; END IF;
 RESET ROLE;
 IF evidence_time IS NULL OR NOT EXISTS(SELECT 1 FROM control.provider_enablements
 WHERE request_id=req AND started_at=started_time AND observed_at=evidence_time AND started_session_id=verifier_session)
 OR control.activate_customer_enrollment(req,org,iss,'actor','device')
 OR control.activate_customer_enrollment(req,org,iss,'verifier','device')
 OR control.issue_customer_session(iss,v_subject::text,'target-device',org, date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR EXISTS(SELECT 1 FROM control.identity_accounts WHERE id=v_account AND is_active)
 THEN RAISE EXCEPTION 'Enablement audit or inactive boundary failed'; END IF;
 DELETE FROM control.enrollment_activator_grants WHERE account_id=verifier AND organization_id=org;
 SET LOCAL ROLE platform_enablement_fixture;
 IF control.resolve_provider_enablement_nonce(req,org,iss,'verifier','device') IS NOT NULL
 THEN RAISE EXCEPTION 'Revoked activation grant accepted'; END IF;
 RESET ROLE;
 IF has_table_privilege('platform_expired_enablement_fixture','control.expired_enablement_targets','SELECT')
 OR has_function_privilege('platform_expired_enablement_fixture','control.begin_provider_enablement(uuid,uuid,text,text,text,uuid,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_runtime','control.claim_expired_enablement(text)','EXECUTE')
 THEN RAISE EXCEPTION 'Expired enrollment capability not isolated'; END IF;
 SET LOCAL ROLE platform_expired_enablement_fixture;
 IF EXISTS(SELECT 1 FROM control.claim_expired_enablement(iss))
 THEN RAISE EXCEPTION 'Unexpired enablement claimed'; END IF;
 RESET ROLE;
 -- Advance only the disposable handoff timestamps. Preserve its duration and
 -- confirmation order; the real service never rewrites those timestamps.
 UPDATE control.recipient_handoff_challenges SET issued_at=issued_at-interval '1 hour',
 expires_at=expires_at-interval '1 hour',confirmed_at=confirmed_at-interval '1 hour' WHERE request_id=req;
 SET LOCAL ROLE platform_expired_enablement_fixture;
 IF EXISTS(SELECT 1 FROM control.claim_expired_enablement(replace(iss,'business','platform-admin')))
 THEN RAISE EXCEPTION 'Cross-realm expired enrollment claim'; END IF;
 SELECT * INTO claimed FROM control.claim_expired_enablement(iss);
 IF claimed.request_id IS DISTINCT FROM req OR claimed.organization_id IS DISTINCT FROM org
 OR claimed.ownership_nonce IS DISTINCT FROM nonce OR claimed.provider_subject IS DISTINCT FROM v_subject
 OR claimed.credential_id IS DISTINCT FROM v_credential
 OR EXISTS(SELECT 1 FROM control.claim_expired_enablement(iss))
 OR control.observe_expired_enablement_disabled(req,gen_random_uuid(),iss,org,nonce,v_subject,v_credential)
 OR control.observe_expired_enablement_disabled(req,claimed.lease_id,iss,org,nonce,v_subject2,v_credential)
 THEN RAISE EXCEPTION 'Expired enrollment claim or lease mismatch'; END IF;
 IF NOT control.observe_expired_enablement_disabled(req,claimed.lease_id,iss,org,nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Exact disabled observation rejected'; END IF;
 IF EXISTS(SELECT 1 FROM control.claim_expired_enablement(iss))
 THEN RAISE EXCEPTION 'Immediate duplicate expired enrollment claim'; END IF;
 RESET ROLE;
 IF NOT EXISTS(SELECT 1 FROM control.expired_enablement_reconciliation WHERE request_id=req
 AND attempts=1 AND last_disabled_at IS NOT NULL AND lease_id IS NULL AND next_check_at>last_disabled_at)
 OR EXISTS(SELECT 1 FROM control.expired_enablement_reconciliation WHERE request_id=stranded)
 THEN RAISE EXCEPTION 'Expired enrollment observation or scope failed'; END IF;
 UPDATE control.expired_enablement_reconciliation SET next_check_at=clock_timestamp()-interval '1 second' WHERE request_id=req;
 SET LOCAL ROLE platform_expired_enablement_fixture;
 SELECT * INTO claimed FROM control.claim_expired_enablement(iss);
 IF claimed.request_id IS DISTINCT FROM req
 THEN RAISE EXCEPTION 'Delayed-write recheck not scheduled'; END IF;
 RESET ROLE;
 IF control.issue_customer_session(iss,v_subject::text,'late-provider-device',org,date_trunc('second',transaction_timestamp())) IS NOT NULL
 THEN RAISE EXCEPTION 'Expired enrollment gained a local session'; END IF;
END
$test$;
ROLLBACK;
