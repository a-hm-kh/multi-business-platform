-- Rollback-only: atomic activation, ordinary session management and cross-org denial.
BEGIN;
CREATE ROLE platform_local_activation_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE platform_account_management_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_local_activation_fixture,platform_account_management_fixture;
GRANT EXECUTE ON FUNCTION control.resolve_verified_local_activation_nonce(uuid,uuid,text,text,text,text,text,timestamptz),
 control.activate_verified_provider_enrollment(uuid,uuid,text,text,text,text,text,timestamptz,uuid,uuid) TO platform_local_activation_fixture;
GRANT EXECUTE ON FUNCTION control.issue_ordinary_customer_session(uuid,text,text,text,timestamptz),
 control.list_own_customer_sessions(uuid,text,text,text,timestamptz),control.revoke_own_customer_session(uuid,text,text,text,timestamptz,uuid),
 control.list_managed_customer_sessions(uuid,text,text,text,timestamptz,uuid),control.revoke_managed_customer_session(uuid,text,text,text,timestamptz,uuid),
 control.suspend_ordinary_account(uuid,text,text,text,timestamptz,uuid) TO platform_account_management_fixture;
CREATE ROLE platform_suspension_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_suspension_fixture;
GRANT EXECUTE ON FUNCTION control.resolve_pending_provider_suspension(uuid),
 control.observe_provider_suspension(uuid,uuid,uuid,uuid,uuid) TO platform_suspension_fixture;
CREATE ROLE platform_queued_suspension_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_queued_suspension_fixture;
GRANT EXECUTE ON FUNCTION control.claim_provider_suspension(text),
 control.observe_claimed_provider_suspension(uuid,uuid,text,uuid,uuid,uuid,uuid) TO platform_queued_suspension_fixture;
DO $test$
DECLARE
 org uuid:=gen_random_uuid(); actor uuid:=gen_random_uuid(); req uuid:=gen_random_uuid(); stranded uuid:=gen_random_uuid();
 nonce uuid; nonce2 uuid; v_subject uuid:=gen_random_uuid(); v_subject2 uuid:=gen_random_uuid();
 v_credential uuid:=gen_random_uuid(); v_credential2 uuid:=gen_random_uuid(); v_session uuid; v_account uuid;
 digest bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 digest2 bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
 verifier uuid:=gen_random_uuid(); verifier_session uuid; evidence_time timestamptz; started_time timestamptz; target_auth timestamptz; activation_at timestamptz; second_session uuid; third_session uuid; other_org uuid:=gen_random_uuid(); other_account uuid:=gen_random_uuid(); other_session uuid; own_list jsonb; suspension_observed timestamptz; claimed record; old_lease uuid; iss text:='https://initial-write.invalid/realms/business';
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
 IF control.resolve_verified_local_activation_nonce(req,org,iss,'verifier','device',v_subject::text,'target-device',target_auth) IS NOT NULL
 THEN RAISE EXCEPTION 'Missing login receipt accepted'; END IF;
 IF NOT control.record_verified_target_login(req,org,iss,v_subject::text,'target-device',target_auth,nonce,v_credential)
 THEN RAISE EXCEPTION 'Target proof setup failed'; END IF;
 IF has_function_privilege('platform_runtime','control.activate_verified_provider_enrollment(uuid,uuid,text,text,text,text,text,timestamptz,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_session_writer','control.activate_verified_provider_enrollment(uuid,uuid,text,text,text,text,text,timestamptz,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_local_activation_fixture','control.issue_ordinary_customer_session(uuid,text,text,text,timestamptz)','EXECUTE')
 OR has_function_privilege('platform_account_management_fixture','control.activate_verified_provider_enrollment(uuid,uuid,text,text,text,text,text,timestamptz,uuid,uuid)','EXECUTE')
 OR has_table_privilege('platform_account_management_fixture','control.identity_accounts','UPDATE')
 OR has_table_privilege('platform_account_management_fixture','control.account_manager_grants','INSERT')
 OR has_table_privilege('platform_account_management_fixture','control.account_management_audit','UPDATE')
 THEN RAISE EXCEPTION 'Activation/management privilege boundary failed'; END IF;
 SET LOCAL ROLE platform_account_management_fixture;
 IF control.issue_ordinary_customer_session(org,iss,v_subject::text,'target-device', date_trunc('second',transaction_timestamp())) IS NOT NULL
 THEN RAISE EXCEPTION 'Premature session accepted'; END IF;
 RESET ROLE;
 SET LOCAL ROLE platform_local_activation_fixture;
 IF control.resolve_verified_local_activation_nonce(req,org,iss,'actor','device',v_subject::text,'target-device',target_auth) IS NOT NULL
 OR control.resolve_verified_local_activation_nonce(req,org,iss,'verifier','second-device',v_subject::text,'target-device',target_auth) IS NOT NULL
 OR control.resolve_verified_local_activation_nonce(req,other_org,iss,'verifier','device',v_subject::text,'target-device',target_auth) IS NOT NULL
 OR control.resolve_verified_local_activation_nonce(req,org,iss,'verifier','device',v_subject::text,'logged-out-device',target_auth) IS NOT NULL
 OR control.resolve_verified_local_activation_nonce(req,org,iss,'verifier','device',v_subject::text,'another-device',target_auth) IS NOT NULL
 OR control.activate_verified_provider_enrollment(req,org,iss,'verifier','device',v_subject::text,'target-device',target_auth,nonce2,v_credential)
 OR control.activate_verified_provider_enrollment(req,org,iss,'verifier','device',v_subject::text,'target-device',target_auth,nonce,v_credential2)
 THEN RAISE EXCEPTION 'Invalid activation accepted'; END IF;
 IF NOT control.activate_verified_provider_enrollment(req,org,iss,'verifier','device',v_subject::text,'target-device',target_auth,nonce,v_credential)
 THEN RAISE EXCEPTION 'Valid activation failed'; END IF;
 RESET ROLE;
 SELECT activated_at INTO activation_at FROM control.approved_enrollments WHERE request_id=req;
 IF activation_at IS NULL OR NOT EXISTS(SELECT 1 FROM control.approved_enrollments a
 JOIN control.identity_accounts i ON i.id=a.account_id
 JOIN control.organization_memberships m ON m.account_id=i.id AND m.organization_id=a.organization_id
 JOIN control.external_identities x ON x.account_id=i.id AND x.subject=v_subject::text AND x.issuer=iss
 WHERE a.request_id=req AND a.activated_session_id=verifier_session AND a.activated_by=verifier
 AND i.is_active AND m.is_active AND x.is_active)
 OR EXISTS(SELECT 1 FROM control.customer_sessions WHERE account_id=v_account)
 THEN RAISE EXCEPTION 'Atomic activation evidence failed'; END IF;
 SET LOCAL ROLE platform_local_activation_fixture;
 IF control.activate_verified_provider_enrollment(req,org,iss,'verifier','device',v_subject::text,'target-device',target_auth,nonce,v_credential)
 THEN RAISE EXCEPTION 'Activation replay accepted'; END IF;
 RESET ROLE;
 IF EXISTS(SELECT 1 FROM control.provider_suspension_reconciliation WHERE request_id=req)
 THEN RAISE EXCEPTION 'Unsuspended account queued'; END IF;
 -- Independent organization and active session must survive all operations.
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(other_org,'Other management scope','restaurant','active','USD','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(other_account,other_org,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(other_account,other_org,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(iss,'other-account',other_account,true);
 other_session:=control.issue_customer_session(iss,'other-account','other-org-device',other_org, date_trunc('second',transaction_timestamp()));
 IF other_session IS NULL THEN RAISE EXCEPTION 'Missing unrelated session'; END IF;
 SET LOCAL ROLE platform_account_management_fixture;
 IF control.issue_ordinary_customer_session(other_org,iss,v_subject::text,'target-device', date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR control.issue_ordinary_customer_session(org,iss,v_subject::text,'logged-out-device', date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR control.issue_ordinary_customer_session(org,iss,'verifier','device', date_trunc('second',transaction_timestamp())) IS NOT NULL
 THEN RAISE EXCEPTION 'Invalid ordinary session issuance accepted'; END IF;
 v_session:=control.issue_ordinary_customer_session(org,iss,v_subject::text,'target-device', date_trunc('second',transaction_timestamp()));
 second_session:=control.issue_ordinary_customer_session(org,iss,v_subject::text,'second-target-device', date_trunc('second',transaction_timestamp()));
 third_session:=control.issue_ordinary_customer_session(org,iss,v_subject::text,'third-target-device', date_trunc('second',transaction_timestamp()));
 IF v_session IS NULL OR second_session IS NULL OR third_session IS NULL
 OR v_session=second_session OR v_session=third_session OR second_session=third_session
 OR control.issue_ordinary_customer_session(org,iss,v_subject::text,'target-device', date_trunc('second',transaction_timestamp())) IS DISTINCT FROM v_session
 THEN RAISE EXCEPTION 'Ordinary session issue failed'; END IF;
 -- Same signed provider sid with a different or missing original auth_time must not read or revoke.
 IF control.list_own_customer_sessions(org,iss,v_subject::text,'target-device',NULL) IS NOT NULL
 OR control.list_own_customer_sessions(org,iss,v_subject::text,'target-device',date_trunc('second',transaction_timestamp())-interval '1 second') IS NOT NULL
 OR control.revoke_own_customer_session(org,iss,v_subject::text,'target-device',date_trunc('second',transaction_timestamp())-interval '1 second',second_session)
 THEN RAISE EXCEPTION 'Mismatched original authentication accepted for self management'; END IF;
 own_list:=control.list_own_customer_sessions(org,iss,v_subject::text,'target-device',date_trunc('second',transaction_timestamp()));
 IF jsonb_array_length(own_list) IS DISTINCT FROM 3
 OR NOT own_list @> jsonb_build_array(jsonb_build_object('session_id',v_session,'is_current',true))
 OR control.list_own_customer_sessions(other_org,iss,v_subject::text,'target-device',date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR control.list_managed_customer_sessions(org,iss,'verifier','device',date_trunc('second',transaction_timestamp()),v_account) IS NOT NULL
 OR control.revoke_managed_customer_session(org,iss,'verifier','device',date_trunc('second',transaction_timestamp()),third_session)
 OR control.suspend_ordinary_account(org,iss,'verifier','device',date_trunc('second',transaction_timestamp()),v_account)
 OR control.revoke_own_customer_session(org,iss,v_subject::text,'target-device',date_trunc('second',transaction_timestamp()),other_session)
 THEN RAISE EXCEPTION 'Invalid management accepted or own list mismatch'; END IF;
 IF NOT control.revoke_own_customer_session(org,iss,v_subject::text,'target-device',date_trunc('second',transaction_timestamp()),second_session)
 OR NOT control.revoke_own_customer_session(org,iss,v_subject::text,'target-device',date_trunc('second',transaction_timestamp()),second_session)
 OR control.issue_ordinary_customer_session(org,iss,v_subject::text,'second-target-device', date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR control.list_own_customer_sessions(org,iss,v_subject::text,'second-target-device',date_trunc('second',transaction_timestamp())) IS NOT NULL
 THEN RAISE EXCEPTION 'Own session revocation failed'; END IF;
 RESET ROLE;
 INSERT INTO control.account_manager_grants(account_id,organization_id) VALUES(verifier,org);
 SET LOCAL ROLE platform_account_management_fixture;
 IF control.list_managed_customer_sessions(org,iss,'verifier','device',NULL,v_account) IS NOT NULL
 OR control.revoke_managed_customer_session(org,iss,'verifier','device',date_trunc('second',transaction_timestamp())-interval '1 second',third_session)
 OR control.suspend_ordinary_account(org,iss,'verifier','device',date_trunc('second',transaction_timestamp())-interval '1 second',v_account)
 THEN RAISE EXCEPTION 'Mismatched original authentication accepted for managed operations'; END IF;
 IF jsonb_array_length(control.list_managed_customer_sessions(org,iss,'verifier','device',date_trunc('second',transaction_timestamp()),v_account)) IS DISTINCT FROM 2
 OR control.list_managed_customer_sessions(org,iss,'verifier','device',date_trunc('second',transaction_timestamp()),actor) IS NOT NULL
 OR control.list_managed_customer_sessions(org,iss,'verifier','device',date_trunc('second',transaction_timestamp()),other_account) IS NOT NULL
 OR control.revoke_managed_customer_session(org,iss,'verifier','device',date_trunc('second',transaction_timestamp()),other_session)
 OR control.suspend_ordinary_account(org,iss,'verifier','device',date_trunc('second',transaction_timestamp()),actor)
 OR control.suspend_ordinary_account(org,iss,'verifier','device',date_trunc('second',transaction_timestamp()),other_account)
 THEN RAISE EXCEPTION 'Manager scope failed'; END IF;
 IF NOT control.revoke_managed_customer_session(org,iss,'verifier','device',date_trunc('second',transaction_timestamp()),third_session)
 OR NOT control.revoke_managed_customer_session(org,iss,'verifier','device',date_trunc('second',transaction_timestamp()),third_session)
 OR NOT control.suspend_ordinary_account(org,iss,'verifier','device',date_trunc('second',transaction_timestamp()),v_account)
 OR control.suspend_ordinary_account(org,iss,'verifier','device',date_trunc('second',transaction_timestamp()),v_account)
 OR control.issue_ordinary_customer_session(org,iss,v_subject::text,'new-target-device', date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR control.list_own_customer_sessions(org,iss,v_subject::text,'target-device',date_trunc('second',transaction_timestamp())) IS NOT NULL
 THEN RAISE EXCEPTION 'Managed session revoke/suspension failed'; END IF;
 RESET ROLE;
 IF EXISTS(SELECT 1 FROM control.customer_sessions WHERE account_id=v_account AND revoked_at IS NULL)
 OR EXISTS(SELECT 1 FROM control.identity_accounts WHERE id=v_account AND is_active)
 OR NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=other_session AND revoked_at IS NULL)
 OR (SELECT count(*) FROM control.account_management_audit WHERE target_account_id=v_account)<>3
 OR NOT EXISTS(SELECT 1 FROM control.account_management_audit WHERE actor_account_id=v_account AND actor_session_id=v_session
 AND target_session_id=second_session AND action='session_revoked')
 OR NOT EXISTS(SELECT 1 FROM control.account_management_audit WHERE actor_account_id=verifier AND actor_session_id=verifier_session
 AND target_session_id=third_session AND action='session_revoked')
 OR NOT EXISTS(SELECT 1 FROM control.account_management_audit WHERE actor_account_id=verifier AND actor_session_id=verifier_session
 AND target_account_id=v_account AND action='account_suspended')
 OR NOT EXISTS(SELECT 1 FROM control.approved_enrollments WHERE request_id=req AND activated_at=activation_at)
 THEN RAISE EXCEPTION 'Management audit or isolated denial failed'; END IF;
 SET LOCAL ROLE platform_local_activation_fixture;
 IF control.activate_verified_provider_enrollment(req,org,iss,'verifier','device',v_subject::text,'target-device',target_auth,nonce,v_credential)
 THEN RAISE EXCEPTION 'Suspended account reactivated by replay'; END IF;
 RESET ROLE;
 IF NOT EXISTS(SELECT 1 FROM control.provider_suspension_reconciliation q
 JOIN control.account_management_audit h ON h.id=q.audit_id WHERE q.request_id=req
 AND h.target_account_id=v_account AND h.action='account_suspended' AND q.observed_at IS NULL)
 OR (SELECT count(*) FROM control.provider_suspension_reconciliation)<>1
 OR has_table_privilege('platform_suspension_fixture','control.provider_suspension_reconciliation','UPDATE')
 OR has_function_privilege('platform_account_management_fixture','control.observe_provider_suspension(uuid,uuid,uuid,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_suspension_fixture','control.activate_verified_provider_enrollment(uuid,uuid,text,text,text,text,text,timestamptz,uuid,uuid)','EXECUTE')
 THEN RAISE EXCEPTION 'Suspension queue or isolation failed'; END IF;
 SET LOCAL ROLE platform_suspension_fixture;
 IF NOT EXISTS(SELECT 1 FROM control.resolve_pending_provider_suspension(req) q
 WHERE q.organization_id=org AND q.ownership_nonce=nonce AND q.provider_subject=v_subject AND q.credential_id=v_credential)
 OR EXISTS(SELECT 1 FROM control.resolve_pending_provider_suspension(stranded))
 OR control.observe_provider_suspension(req,other_org,nonce,v_subject,v_credential)
 OR control.observe_provider_suspension(req,org,nonce2,v_subject,v_credential)
 OR control.observe_provider_suspension(req,org,nonce,v_subject2,v_credential)
 OR control.observe_provider_suspension(req,org,nonce,v_subject,v_credential2)
 THEN RAISE EXCEPTION 'Suspension observation boundary failed'; END IF;
 RESET ROLE;
 IF has_function_privilege('platform_runtime','control.claim_provider_suspension(text)','EXECUTE')
 OR has_function_privilege('platform_queued_suspension_fixture','control.observe_provider_suspension(uuid,uuid,uuid,uuid,uuid)','EXECUTE')
 OR has_table_privilege('platform_queued_suspension_fixture','control.provider_suspension_reconciliation','UPDATE')
 THEN RAISE EXCEPTION 'Queued suspension capability not isolated'; END IF;
 SET LOCAL ROLE platform_queued_suspension_fixture;
 IF EXISTS(SELECT 1 FROM control.claim_provider_suspension(replace(iss,'business','platform-admin')))
 OR EXISTS(SELECT 1 FROM control.claim_provider_suspension('https://unrelated.invalid/realms/business'))
 THEN RAISE EXCEPTION 'Wrong realm suspension claim'; END IF;
 SELECT * INTO claimed FROM control.claim_provider_suspension(iss);
 IF claimed.request_id IS DISTINCT FROM req OR claimed.organization_id IS DISTINCT FROM org
 OR claimed.ownership_nonce IS DISTINCT FROM nonce OR claimed.provider_subject IS DISTINCT FROM v_subject
 OR claimed.credential_id IS DISTINCT FROM v_credential
 OR EXISTS(SELECT 1 FROM control.claim_provider_suspension(iss))
 OR control.observe_claimed_provider_suspension(req,gen_random_uuid(),iss,org,nonce,v_subject,v_credential)
 OR control.observe_claimed_provider_suspension(req,claimed.lease_id,iss,other_org,nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Exact suspension claim or scope failed'; END IF;
 old_lease:=claimed.lease_id;
 RESET ROLE;
 SET LOCAL ROLE platform_suspension_fixture;
 IF control.observe_provider_suspension(req,org,nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Legacy observation bypassed lease'; END IF;
 RESET ROLE;
 UPDATE control.provider_suspension_reconciliation SET lease_until=clock_timestamp()-interval '1 second' WHERE request_id=req;
 SET LOCAL ROLE platform_queued_suspension_fixture;
 SELECT * INTO claimed FROM control.claim_provider_suspension(iss);
 IF claimed.request_id IS DISTINCT FROM req OR claimed.lease_id IS NOT DISTINCT FROM old_lease
 OR control.observe_claimed_provider_suspension(req,old_lease,iss,org,nonce,v_subject,v_credential)
 OR NOT control.observe_claimed_provider_suspension(req,claimed.lease_id,iss,org,nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Suspension lease retry failed'; END IF;
 IF EXISTS(SELECT 1 FROM control.claim_provider_suspension(iss))
 THEN RAISE EXCEPTION 'Observed suspension reclaimed'; END IF;
 RESET ROLE;
 SELECT observed_at INTO suspension_observed FROM control.provider_suspension_reconciliation WHERE request_id=req;
 SET LOCAL ROLE platform_suspension_fixture;
 IF EXISTS(SELECT 1 FROM control.resolve_pending_provider_suspension(req))
 OR control.observe_provider_suspension(req,org,nonce,v_subject,v_credential)
 THEN RAISE EXCEPTION 'Suspension observation replay accepted'; END IF;
 RESET ROLE;
 IF suspension_observed IS NULL OR NOT EXISTS(SELECT 1 FROM control.provider_suspension_reconciliation
 WHERE request_id=req AND observed_at=suspension_observed AND attempts=2 AND lease_id IS NULL)
 THEN RAISE EXCEPTION 'Suspension audit missing'; END IF;
END
$test$;
ROLLBACK;
