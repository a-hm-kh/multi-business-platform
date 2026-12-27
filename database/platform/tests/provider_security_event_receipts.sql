BEGIN;
CREATE ROLE platform_security_event_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_security_event_fixture;
GRANT EXECUTE ON FUNCTION control.receive_provider_security_event(text,text,text,text,timestamptz) TO platform_security_event_fixture;
DO $test$
DECLARE business text:='https://event.invalid/realms/business'; admin text:='https://event.invalid/realms/platform-admin';
 org uuid:=gen_random_uuid(); org2 uuid:=gen_random_uuid(); a uuid:=gen_random_uuid(); b uuid:=gen_random_uuid();
 sid uuid; peer uuid; other_session uuid; admin_session uuid;
 auth timestamptz:=date_trunc('second',clock_timestamp())-interval '2 minutes';
 event_at timestamptz:=date_trunc('milliseconds',clock_timestamp())-interval '1 second';
 v_cutoff timestamptz;
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(org,'Security events A','restaurant','active','EUR','UTC','en'),(org2,'Security events B','restaurant','active','EUR','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(a,org,true),(b,org2,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(a,org,true),(b,org2,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(business,'a',a,true),(business,'b',b,true);
 INSERT INTO control.platform_administrator_grants(issuer,subject,is_active) VALUES(admin,'a',true);
 sid:=control.issue_customer_session(business,'a','device',org,auth);
 peer:=control.issue_customer_session(business,'a','peer',org,auth);
 other_session:=control.issue_customer_session(business,'b','device',org2,auth);
 admin_session:=control.issue_platform_administrator_session(admin,'a','device',auth);
 IF sid IS NULL OR peer IS NULL OR other_session IS NULL OR admin_session IS NULL
 OR NOT control.record_initial_verified_security_contact(business,'a','same@example.invalid',gen_random_uuid())
 OR NOT control.record_initial_verified_security_contact(admin,'a','same@example.invalid',gen_random_uuid())
 THEN RAISE EXCEPTION 'Security event fixture setup failed'; END IF;
 IF has_table_privilege('platform_security_event_fixture','control.provider_security_event_receipts','INSERT')
 OR has_function_privilege('platform_security_event_fixture','control.apply_verified_identity_security_event(text,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_runtime','control.receive_provider_security_event(text,text,text,text,timestamptz)','EXECUTE')
 THEN RAISE EXCEPTION 'Security event capability not isolated'; END IF;
 SET LOCAL ROLE platform_security_event_fixture;
 IF control.receive_provider_security_event(business,'bad/id','a','password_changed',event_at)
 OR control.receive_provider_security_event(business,'event-1','a','login',event_at)
 OR control.receive_provider_security_event(business,'event-1','a','password_changed',clock_timestamp()+interval '1 hour')
 OR control.receive_provider_security_event(business,'unknown','missing','password_changed',event_at)
 THEN RAISE EXCEPTION 'Invalid or unknown security event accepted'; END IF;
 IF NOT control.receive_provider_security_event(business,'event-1','a','password_changed',event_at)
 THEN RAISE EXCEPTION 'Exact event receipt rejected'; END IF;
 RESET ROLE;
 SELECT credential_reauthenticate_after INTO v_cutoff FROM control.identity_accounts WHERE id=a;
 IF v_cutoff IS NULL OR v_cutoff<event_at
 OR (SELECT count(*) FROM control.customer_sessions WHERE id IN(sid,peer) AND revoked_at IS NOT NULL)<>2
 OR EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=other_session AND revoked_at IS NOT NULL)
 OR EXISTS(SELECT 1 FROM control.platform_administrator_sessions WHERE id=admin_session AND revoked_at IS NOT NULL)
 THEN RAISE EXCEPTION 'Security event revocation scope failed'; END IF;
 SET LOCAL ROLE platform_security_event_fixture;
 IF NOT control.receive_provider_security_event(business,'event-1','a','password_changed',event_at)
 OR control.receive_provider_security_event(business,'event-1','b','password_changed',event_at)
 OR control.receive_provider_security_event(business,'event-1','a','recovery_contact_changed',event_at)
 OR control.receive_provider_security_event(business,'event-1','a','password_changed',event_at-interval '1 millisecond')
 THEN RAISE EXCEPTION 'Security event replay or conflict failed'; END IF;
 IF NOT control.receive_provider_security_event(admin,'event-1','a','recovery_contact_changed',event_at)
 THEN RAISE EXCEPTION 'Independent admin realm event failed'; END IF;
 RESET ROLE;
 IF (SELECT credential_reauthenticate_after FROM control.identity_accounts WHERE id=a) IS DISTINCT FROM v_cutoff
 OR NOT EXISTS(SELECT 1 FROM control.platform_administrator_sessions WHERE id=admin_session AND revoked_at IS NOT NULL)
 OR EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=other_session AND revoked_at IS NOT NULL)
 OR (SELECT count(*) FROM control.provider_security_event_receipts WHERE issuer IN(business,admin))<>2
 OR (SELECT count(*) FROM control.provider_security_event_receipts r JOIN control.identity_security_audit e ON e.id=r.audit_id
 JOIN control.identity_security_notifications n ON n.audit_id=e.id WHERE r.issuer IN(business,admin)
 AND r.subject=e.subject AND r.kind=e.kind AND n.email='same@example.invalid')<>2
 THEN RAISE EXCEPTION 'Security event receipt, audit, notification or replay state failed'; END IF;
 IF control.issue_customer_session(business,'a','new-old-device',org,auth) IS NOT NULL
 OR control.issue_platform_administrator_session(admin,'a','new-old-device',auth) IS NOT NULL
 THEN RAISE EXCEPTION 'Pre-event authentication revived'; END IF;
END
$test$;
ROLLBACK;
