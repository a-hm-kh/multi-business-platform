BEGIN;
CREATE ROLE platform_recovery_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE platform_recovery_start_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_recovery_start_fixture;
GRANT EXECUTE ON FUNCTION control.resolve_recovery_start_target(text,text,text,timestamptz,text,text),
 control.begin_verified_identity_recovery(uuid,text,text,text,timestamptz,text,text,text,uuid) TO platform_recovery_start_fixture;
CREATE ROLE platform_recovery_dispatch_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_recovery_dispatch_fixture;
GRANT EXECUTE ON FUNCTION control.claim_next_identity_recovery_dispatch(text),
 control.observe_identity_recovery_dispatch(uuid,text,text) TO platform_recovery_dispatch_fixture;
CREATE ROLE platform_notification_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_recovery_fixture,platform_notification_fixture;
GRANT EXECUTE ON FUNCTION control.begin_identity_recovery(uuid,text,text,text,timestamptz,text,text,uuid),
 control.claim_identity_recovery_dispatch(uuid),control.observe_identity_recovery_dispatch(uuid,text,text),
 control.complete_identity_recovery(uuid,text,text,timestamptz,boolean,text,uuid,timestamptz) TO platform_recovery_fixture;
GRANT EXECUTE ON FUNCTION control.claim_identity_security_notification(),control.ack_identity_security_notification(uuid,uuid) TO platform_notification_fixture;
DO $test$
DECLARE business text:='http://127.0.0.1:5081/realms/business'; admin text:='http://127.0.0.1:5081/realms/platform-admin';
 org uuid:=gen_random_uuid(); org2 uuid:=gen_random_uuid(); account uuid:=gen_random_uuid(); other uuid:=gen_random_uuid();
 auth timestamptz:=date_trunc('second',clock_timestamp())-interval '30 seconds'; actor uuid; grant_id uuid;
 old uuid; other_session uuid; recovery uuid:=gen_random_uuid(); baseline uuid:=gen_random_uuid(); replacement uuid:=gen_random_uuid();
 evidence uuid:=gen_random_uuid(); created timestamptz; fresh timestamptz; mail record; old_cutoff timestamptz; new_session uuid;
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(org,'Recovery fixture A','restaurant','active','EUR','UTC','en'),(org2,'Recovery fixture B','restaurant','active','EUR','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(account,org,true),(other,org2,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(account,org,true),(other,org2,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(business,'recover-target',account,true),(business,'recover-other',other,true);
 INSERT INTO control.platform_administrator_grants(issuer,subject,is_active) VALUES(admin,'recover-operator',true) RETURNING id INTO grant_id;
 actor:=control.issue_platform_administrator_session(admin,'recover-operator','actor',auth);
 old:=control.issue_customer_session(business,'recover-target','old',org,auth);
 other_session:=control.issue_customer_session(business,'recover-other','other',org2,auth);
 IF actor IS NULL OR old IS NULL OR other_session IS NULL THEN RAISE EXCEPTION 'Recovery fixture issuance failed'; END IF;
 IF NOT control.record_initial_verified_security_contact(business,'recover-target','recipient@example.invalid',evidence)
 OR NOT control.record_initial_verified_security_contact(business,'recover-target','recipient@example.invalid',evidence)
 OR control.record_initial_verified_security_contact(business,'recover-target','attacker@example.invalid',gen_random_uuid())
 OR NOT control.record_initial_verified_security_contact(business,'recover-other','recipient@example.invalid',gen_random_uuid())
 THEN RAISE EXCEPTION 'Contact binding or independence failed'; END IF;
 IF control.begin_identity_recovery(recovery,admin,'recover-operator','actor',auth,business,'recover-target',baseline)
 THEN RAISE EXCEPTION 'Unscoped recovery permitted'; END IF;
 IF control.resolve_recovery_start_target(admin,'recover-operator','actor',auth,business,'recover-target') IS NOT NULL
 THEN RAISE EXCEPTION 'Unscoped preflight allowed'; END IF;
 INSERT INTO control.platform_recovery_operator_grants(grant_id,scope_id) VALUES(grant_id,org);
 IF has_function_privilege('platform_recovery_start_fixture','control.begin_identity_recovery(uuid,text,text,text,timestamptz,text,text,uuid)','EXECUTE')
 OR has_function_privilege('platform_recovery_start_fixture','control.claim_identity_recovery_dispatch(uuid)','EXECUTE')
 OR has_function_privilege('platform_runtime','control.resolve_recovery_start_target(text,text,text,timestamptz,text,text)','EXECUTE')
 THEN RAISE EXCEPTION 'Recovery start capability not isolated'; END IF;
 SET LOCAL ROLE platform_recovery_start_fixture;
 IF control.resolve_recovery_start_target(admin,'recover-operator','actor',auth,business,'recover-target') IS DISTINCT FROM 'recipient@example.invalid'
 OR control.resolve_recovery_start_target(admin,'recover-operator','actor',auth,business,'recover-other') IS NOT NULL
 OR control.resolve_recovery_start_target(admin,'recover-operator','wrong-device',auth,business,'recover-target') IS NOT NULL
 OR control.begin_verified_identity_recovery(recovery,admin,'recover-operator','actor',auth,business,'recover-target','wrong@example.invalid',baseline)
 OR NOT control.begin_verified_identity_recovery(recovery,admin,'recover-operator','actor',auth,business,'recover-target','recipient@example.invalid',baseline)
 THEN RAISE EXCEPTION 'Recovery preflight or verified start failed'; END IF;
 RESET ROLE;
 IF has_function_privilege('platform_runtime','control.begin_identity_recovery(uuid,text,text,text,timestamptz,text,text,uuid)','EXECUTE')
 OR has_function_privilege('platform_recovery_fixture','control.record_initial_verified_security_contact(text,text,text,uuid)','EXECUTE')
 OR has_function_privilege('platform_notification_fixture','control.complete_identity_recovery(uuid,text,text,timestamptz,boolean,text,uuid,timestamptz)','EXECUTE')
 OR has_table_privilege('platform_notification_fixture','control.identity_security_notifications','UPDATE')
 THEN RAISE EXCEPTION 'Recovery capabilities not isolated'; END IF;
 SET LOCAL ROLE platform_recovery_fixture;
 IF control.begin_identity_recovery(gen_random_uuid(),admin,'recover-operator','actor',auth,business,'recover-other',baseline)
 OR NOT control.begin_identity_recovery(recovery,admin,'recover-operator','actor',auth,business,'recover-target',baseline)
 OR NOT control.begin_identity_recovery(recovery,admin,'recover-operator','actor',auth,business,'recover-target',baseline)
 OR control.begin_identity_recovery(gen_random_uuid(),admin,'recover-operator','actor',auth,business,'recover-target',baseline)
 THEN RAISE EXCEPTION 'Recovery scope or exact retry failed'; END IF;
 RESET ROLE;
 IF has_function_privilege('platform_runtime','control.claim_next_identity_recovery_dispatch(text)','EXECUTE')
 OR has_function_privilege('platform_recovery_dispatch_fixture','control.claim_identity_recovery_dispatch(uuid)','EXECUTE')
 OR has_function_privilege('platform_recovery_dispatch_fixture','control.complete_identity_recovery(uuid,text,text,timestamptz,boolean,text,uuid,timestamptz)','EXECUTE')
 THEN RAISE EXCEPTION 'Queued recovery capability not isolated'; END IF;
 SET LOCAL ROLE platform_recovery_dispatch_fixture;
 IF EXISTS(SELECT 1 FROM control.claim_next_identity_recovery_dispatch(admin))
 OR EXISTS(SELECT 1 FROM control.claim_next_identity_recovery_dispatch('https://unrelated.invalid/realms/business'))
 THEN RAISE EXCEPTION 'Cross-issuer recovery claim'; END IF;
 IF NOT EXISTS(SELECT 1 FROM control.claim_next_identity_recovery_dispatch(business) r
 WHERE r.recovery_id=recovery AND r.issuer=business AND r.subject='recover-target'
 AND r.email='recipient@example.invalid' AND r.baseline_credential=baseline)
 THEN RAISE EXCEPTION 'Exact queued recovery claim failed'; END IF;
 IF EXISTS(SELECT 1 FROM control.claim_next_identity_recovery_dispatch(business))
 OR control.observe_identity_recovery_dispatch(recovery,business,'recover-other')
 OR NOT control.observe_identity_recovery_dispatch(recovery,business,'recover-target')
 THEN RAISE EXCEPTION 'Recovery dispatch scope or replay failed'; END IF;
 RESET ROLE;
 IF NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=old AND revoked_at IS NOT NULL)
 OR control.issue_customer_session(business,'recover-target','unseen',org,auth) IS NOT NULL
 OR NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=other_session AND revoked_at IS NULL)
 THEN RAISE EXCEPTION 'Recovery failed closed or crossed scope'; END IF;
 created:=clock_timestamp();
 PERFORM pg_sleep(1.1);
 fresh:=date_trunc('second',clock_timestamp());
 IF control.issue_customer_session(business,'recover-target','pending',org,fresh) IS NOT NULL
 THEN RAISE EXCEPTION 'Pending recovery allowed new session'; END IF;
 IF control.complete_identity_recovery(recovery,business,'recover-target',fresh,false,'attacker@example.invalid',replacement,created)
 OR control.complete_identity_recovery(recovery,business,'recover-target',fresh,false,'recipient@example.invalid',baseline,auth)
 OR control.complete_identity_recovery(recovery,business,'recover-other',fresh,false,'recipient@example.invalid',replacement,created)
 OR NOT control.complete_identity_recovery(recovery,business,'recover-target',fresh,false,'recipient@example.invalid',baseline,created)
 OR NOT control.complete_identity_recovery(recovery,business,'recover-target',fresh,false,'recipient@example.invalid',baseline,created)
 OR control.complete_identity_recovery(recovery,business,'recover-target',fresh,false,'recipient@example.invalid',baseline,created+interval '1 millisecond')
 THEN RAISE EXCEPTION 'Recovery completion evidence failed'; END IF;
 IF NOT EXISTS(SELECT 1 FROM control.identity_recovery_cases WHERE id=recovery
  AND baseline_credential=replacement_credential AND credential_observed_created_at=created)
 THEN RAISE EXCEPTION 'Same-id credential update timestamp not persisted'; END IF;
 IF control.issue_customer_session(business,'recover-target','completion-token',org,fresh) IS NOT NULL
 THEN RAISE EXCEPTION 'Completion token not forced to reauthenticate'; END IF;
 PERFORM pg_sleep(1.1);
 fresh:=date_trunc('second',clock_timestamp());
 new_session:=control.issue_customer_session(business,'recover-target','new-login',org,fresh);
 IF new_session IS NULL THEN RAISE EXCEPTION 'Fresh login after recovery denied'; END IF;
 IF NOT control.receive_provider_security_event(business,'password-event','recover-target','password_changed',created)
 THEN RAISE EXCEPTION 'Verified security event failed'; END IF;
 IF NOT EXISTS(SELECT 1 FROM control.provider_event_recovery_candidates c WHERE c.issuer=business AND c.event_id='password-event' AND c.recovery_id=recovery)
 THEN RAISE EXCEPTION 'Temporal recovery candidate evidence missing'; END IF;
 SELECT credential_reauthenticate_after INTO old_cutoff FROM control.identity_accounts WHERE id=account;
 IF NOT control.receive_provider_security_event(business,'password-event','recover-target','password_changed',created)
 OR control.receive_provider_security_event(business,'password-event','recover-other','password_changed',created)
 OR (SELECT credential_reauthenticate_after FROM control.identity_accounts WHERE id=account) IS DISTINCT FROM old_cutoff
 OR NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=new_session AND revoked_at IS NOT NULL)
 THEN RAISE EXCEPTION 'Security event retry or isolation failed'; END IF;
 IF (SELECT count(*) FROM control.identity_security_audit WHERE subject='recover-target')<>3
 OR (SELECT count(*) FROM control.identity_security_notifications WHERE email='recipient@example.invalid')<>3
 THEN RAISE EXCEPTION 'Security notice audit mismatch'; END IF;
 SET LOCAL ROLE platform_notification_fixture;
 SELECT * INTO mail FROM control.claim_identity_security_notification();
 IF mail.audit_id IS NULL OR mail.email<>'recipient@example.invalid'
 OR control.ack_identity_security_notification(mail.audit_id,gen_random_uuid())
 OR NOT control.ack_identity_security_notification(mail.audit_id,mail.lease_id)
 OR control.ack_identity_security_notification(mail.audit_id,mail.lease_id)
 THEN RAISE EXCEPTION 'Notification lease or acknowledgement failed'; END IF;
 RESET ROLE;
 IF (SELECT count(*) FROM control.identity_security_notifications WHERE delivered_at IS NOT NULL)<>1
 OR (SELECT count(*) FROM control.identity_security_notifications WHERE delivered_at IS NULL)<>2
 THEN RAISE EXCEPTION 'Notification delivery audit failed'; END IF;
END
$test$;

-- Separate privileged recovery cases: no MFA downgrade, same deadline, no
-- self-recovery through the scoped operator capability. Synthetic SQL evidence
-- is not a substitute for real provider MFA/action-link acceptance.
DO $privileged$
DECLARE business text:='http://127.0.0.1:5081/realms/business';
 admin text:='http://127.0.0.1:5081/realms/platform-admin';
 org uuid:=gen_random_uuid(); owner_id uuid:=gen_random_uuid();
 operator_grant uuid; target_grant uuid; operator_session uuid; owner_session uuid; admin_session uuid;
 owner_case uuid:=gen_random_uuid(); admin_case uuid:=gen_random_uuid();
 owner_credential uuid:=gen_random_uuid(); admin_credential uuid:=gen_random_uuid();
 auth timestamptz; created timestamptz; fresh timestamptz;
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(org,'Privileged recovery fixture','restaurant','active','EUR','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active,owner_mfa_required_since)
 VALUES(owner_id,org,true,clock_timestamp());
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(owner_id,org,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(business,'recover-privileged-owner',owner_id,true);
 INSERT INTO control.platform_administrator_grants(issuer,subject,is_active)
 VALUES(admin,'recover-privileged-operator',true) RETURNING id INTO operator_grant;
 INSERT INTO control.platform_administrator_grants(issuer,subject,is_active)
 VALUES(admin,'recover-privileged-admin',true) RETURNING id INTO target_grant;
 INSERT INTO control.platform_recovery_operator_grants(grant_id,scope_id)
 VALUES(operator_grant,org),(operator_grant,'00000000-0000-0000-0000-000000000000');
 PERFORM pg_sleep(1.1);
 auth:=date_trunc('second',clock_timestamp());
 operator_session:=control.issue_platform_administrator_session(admin,'recover-privileged-operator','operator',auth);
 admin_session:=control.issue_platform_administrator_session(admin,'recover-privileged-admin','old',auth);
 owner_session:=control.issue_owner_customer_session(business,'recover-privileged-owner','old',org,auth);
 IF operator_session IS NULL OR admin_session IS NULL OR owner_session IS NULL
 THEN RAISE EXCEPTION 'Privileged recovery session setup failed'; END IF;
 IF NOT control.record_initial_verified_security_contact(business,'recover-privileged-owner','owner@example.invalid',gen_random_uuid())
 OR NOT control.record_initial_verified_security_contact(admin,'recover-privileged-admin','admin@example.invalid',gen_random_uuid())
 OR NOT control.record_initial_verified_security_contact(admin,'recover-privileged-operator','operator@example.invalid',gen_random_uuid())
 THEN RAISE EXCEPTION 'Privileged contact setup failed'; END IF;
 SET LOCAL ROLE platform_recovery_start_fixture;
 IF control.begin_verified_identity_recovery(gen_random_uuid(),admin,'recover-privileged-operator','operator',auth,admin,'recover-privileged-operator','operator@example.invalid',gen_random_uuid())
 OR NOT control.begin_verified_identity_recovery(owner_case,admin,'recover-privileged-operator','operator',auth,business,'recover-privileged-owner','owner@example.invalid',owner_credential)
 OR NOT control.begin_verified_identity_recovery(admin_case,admin,'recover-privileged-operator','operator',auth,admin,'recover-privileged-admin','admin@example.invalid',admin_credential)
 THEN RAISE EXCEPTION 'Privileged recovery scope or self-recovery denial failed'; END IF;
 RESET ROLE;
 IF NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=owner_session AND revoked_at IS NOT NULL)
 OR NOT EXISTS(SELECT 1 FROM control.platform_administrator_sessions WHERE id=admin_session AND revoked_at IS NOT NULL)
 OR control.resolve_platform_administrator_session(admin,'recover-privileged-operator','operator',auth) IS DISTINCT FROM operator_session
 THEN RAISE EXCEPTION 'Privileged revocation or operator preservation failed'; END IF;
 PERFORM 1 FROM control.claim_identity_recovery_dispatch(owner_case);
 IF NOT FOUND THEN RAISE EXCEPTION 'Owner dispatch claim failed'; END IF;
 PERFORM 1 FROM control.claim_identity_recovery_dispatch(admin_case);
 IF NOT FOUND THEN RAISE EXCEPTION 'Admin dispatch claim failed'; END IF;
 created:=clock_timestamp();
 PERFORM pg_sleep(1.1);
 fresh:=date_trunc('second',clock_timestamp());
 IF control.issue_owner_customer_session(business,'recover-privileged-owner','pending',org,fresh) IS NOT NULL
 OR control.issue_platform_administrator_session(admin,'recover-privileged-admin','pending',fresh) IS NOT NULL
 THEN RAISE EXCEPTION 'Pending privileged recovery permitted session'; END IF;
 IF control.complete_identity_recovery(owner_case,business,'recover-privileged-owner',fresh,false,'owner@example.invalid',owner_credential,created)
 OR control.complete_identity_recovery(admin_case,admin,'recover-privileged-admin',fresh,false,'admin@example.invalid',admin_credential,created)
 OR control.complete_identity_recovery(owner_case,business,'recover-privileged-owner',fresh,NULL,'owner@example.invalid',owner_credential,created)
 OR control.complete_identity_recovery(admin_case,admin,'recover-privileged-admin',fresh,NULL,'admin@example.invalid',admin_credential,created)
 THEN RAISE EXCEPTION 'Privileged recovery bypassed mandatory MFA'; END IF;
 IF NOT control.complete_identity_recovery(owner_case,business,'recover-privileged-owner',fresh,true,'owner@example.invalid',owner_credential,created)
 OR NOT control.complete_identity_recovery(admin_case,admin,'recover-privileged-admin',fresh,true,'admin@example.invalid',admin_credential,created)
 THEN RAISE EXCEPTION 'Privileged MFA completion failed'; END IF;
 IF control.issue_owner_customer_session(business,'recover-privileged-owner','completion',org,fresh) IS NOT NULL
 OR control.issue_platform_administrator_session(admin,'recover-privileged-admin','completion',fresh) IS NOT NULL
 THEN RAISE EXCEPTION 'Completing privileged token permitted session'; END IF;
 PERFORM pg_sleep(1.1);
 fresh:=date_trunc('second',clock_timestamp());
 IF control.issue_customer_session(business,'recover-privileged-owner','ordinary-bypass',org,fresh) IS NOT NULL
 THEN RAISE EXCEPTION 'Recovered owner allowed ordinary issuance'; END IF;
 owner_session:=control.issue_owner_customer_session(business,'recover-privileged-owner','fresh',org,fresh);
 admin_session:=control.issue_platform_administrator_session(admin,'recover-privileged-admin','fresh',fresh);
 IF owner_session IS NULL OR admin_session IS NULL
 OR NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=owner_session AND owner_mfa_verified AND expires_at=authenticated_at+interval '12 hours')
 OR NOT EXISTS(SELECT 1 FROM control.platform_administrator_sessions WHERE id=admin_session AND expires_at=authenticated_at+interval '12 hours')
 OR (SELECT count(*) FROM control.identity_security_audit WHERE subject IN ('recover-privileged-owner','recover-privileged-admin') AND kind IN ('recovery_started','recovery_completed'))<>4
 THEN RAISE EXCEPTION 'Privileged recovery fresh session or audit evidence failed'; END IF;
END
$privileged$;
ROLLBACK;
