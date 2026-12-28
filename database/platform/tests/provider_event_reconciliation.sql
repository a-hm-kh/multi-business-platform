BEGIN;
CREATE ROLE platform_security_gap_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_security_gap_fixture;
GRANT EXECUTE ON FUNCTION control.quarantine_provider_event_gap(text,uuid,text) TO platform_security_gap_fixture;
DO $test$
DECLARE business text:='https://gap.invalid/realms/business'; admin text:='https://gap.invalid/realms/platform-admin';
 other text:='https://other.invalid/realms/business';
 org uuid:=gen_random_uuid(); org2 uuid:=gen_random_uuid(); a uuid:=gen_random_uuid(); b uuid:=gen_random_uuid();
 sid uuid; other_session uuid; admin_session uuid; gap_id uuid:=gen_random_uuid(); admin_gap uuid:=gen_random_uuid();
 auth timestamptz:=date_trunc('second',clock_timestamp())-interval '2 minutes'; v_cutoff timestamptz;
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(org,'Gap fixture A','restaurant','active','EUR','UTC','en'),(org2,'Gap fixture B','restaurant','active','EUR','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(a,org,true),(b,org2,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(a,org,true),(b,org2,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(business,'a',a,true),(other,'b',b,true);
 INSERT INTO control.platform_administrator_grants(issuer,subject,is_active) VALUES(admin,'a',true);
 sid:=control.issue_customer_session(business,'a','device',org,auth);
 other_session:=control.issue_customer_session(other,'b','device',org2,auth);
 admin_session:=control.issue_platform_administrator_session(admin,'a','device',auth);
 IF sid IS NULL OR other_session IS NULL OR admin_session IS NULL THEN RAISE EXCEPTION 'Gap fixture issuance failed'; END IF;
 IF has_table_privilege('platform_security_gap_fixture','control.provider_event_gap_quarantines','DELETE')
 OR has_function_privilege('platform_runtime','control.quarantine_provider_event_gap(text,uuid,text)','EXECUTE')
 OR has_function_privilege('platform_security_gap_fixture','control.receive_provider_security_event(text,text,text,text,timestamptz)','EXECUTE')
 THEN RAISE EXCEPTION 'Gap capability not isolated'; END IF;
 SET LOCAL ROLE platform_security_gap_fixture;
 IF control.quarantine_provider_event_gap('invalid',gap_id,'overflow')
 OR control.quarantine_provider_event_gap(business,gap_id,'unknown')
 OR NOT control.quarantine_provider_event_gap(business,gap_id,'history_lost')
 THEN RAISE EXCEPTION 'Gap quarantine validation failed'; END IF;
 RESET ROLE;
 SELECT credential_reauthenticate_after INTO v_cutoff FROM control.identity_accounts WHERE id=a;
 IF v_cutoff IS NULL OR NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=sid AND revoked_at IS NOT NULL)
 OR EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=other_session AND revoked_at IS NOT NULL)
 OR control.resolve_platform_administrator_session(admin,'a','device',auth) IS DISTINCT FROM admin_session
 THEN RAISE EXCEPTION 'Gap realm isolation or revocation failed'; END IF;
 SET LOCAL ROLE platform_security_gap_fixture;
 IF NOT control.quarantine_provider_event_gap(business,gap_id,'history_lost')
 OR control.quarantine_provider_event_gap(business,gen_random_uuid(),'history_lost')
 OR control.quarantine_provider_event_gap(other,gap_id,'history_lost')
 THEN RAISE EXCEPTION 'Gap exact replay or evidence conflict failed'; END IF;
 RESET ROLE;
 IF (SELECT credential_reauthenticate_after FROM control.identity_accounts WHERE id=a) IS DISTINCT FROM v_cutoff
 THEN RAISE EXCEPTION 'Gap replay changed cutoff'; END IF;
 PERFORM pg_sleep(1.1);
 auth:=date_trunc('second',clock_timestamp());
 IF control.issue_customer_session(business,'a','fresh',org,auth) IS NOT NULL
 OR control.issue_customer_session(other,'b','fresh',org2,auth) IS NULL
 THEN RAISE EXCEPTION 'Quarantine allowed fresh issuance or crossed issuer'; END IF;
 IF NOT control.receive_provider_security_event(business,'late-admin','a','provider_account_changed',clock_timestamp()-interval '1 second')
 THEN RAISE EXCEPTION 'Quarantine blocked late event reconciliation'; END IF;
 IF control.issue_customer_session(business,'a','after-observation',org,auth) IS NOT NULL
 THEN RAISE EXCEPTION 'Late event automatically released quarantine'; END IF;
 SET LOCAL ROLE platform_security_gap_fixture;
 IF NOT control.quarantine_provider_event_gap(admin,admin_gap,'restore_gap')
 THEN RAISE EXCEPTION 'Administrator quarantine failed'; END IF;
 RESET ROLE;
 IF control.resolve_platform_administrator_session(admin,'a','device',auth) IS NOT NULL
 OR control.issue_platform_administrator_session(admin,'a','fresh',auth) IS NOT NULL
 OR NOT EXISTS(SELECT 1 FROM control.platform_administrator_sessions WHERE id=admin_session AND revoked_at IS NOT NULL)
 OR (SELECT count(*) FROM control.provider_event_gap_quarantines WHERE issuer IN(business,admin))<>2
 OR NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=other_session AND revoked_at IS NULL)
 THEN RAISE EXCEPTION 'Administrator quarantine or independent realm preservation failed'; END IF;
END
$test$;
ROLLBACK;
