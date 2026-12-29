BEGIN;
CREATE ROLE platform_contact_approval_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_contact_approval_fixture;
GRANT EXECUTE ON FUNCTION control.resolve_initial_contact_approver(text,text,text,timestamptz,text,text),
 control.approve_initial_security_contact(uuid,text,text,text,timestamptz,text,text,text) TO platform_contact_approval_fixture;
DO $test$
DECLARE business text:='https://approval.invalid/realms/business'; admin text:='https://approval.invalid/realms/platform-admin';
 org uuid:=gen_random_uuid(); org2 uuid:=gen_random_uuid(); a uuid:=gen_random_uuid(); b uuid:=gen_random_uuid();
 candidate uuid:=gen_random_uuid(); v_grant uuid; actor uuid;
 auth timestamptz:=date_trunc('second',clock_timestamp())-interval '2 seconds';
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(org,'Contact approval A','restaurant','active','EUR','UTC','en'),(org2,'Contact approval B','restaurant','active','EUR','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(a,org,true),(b,org2,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(a,org,true),(b,org2,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(business,'a',a,true),(business,'b',b,true);
 INSERT INTO control.platform_administrator_grants(issuer,subject,is_active) VALUES(admin,'actor',true) RETURNING id INTO v_grant;
 actor:=control.issue_platform_administrator_session(admin,'actor','device',auth);
 IF actor IS NULL THEN RAISE EXCEPTION 'Missing approval actor'; END IF;
 INSERT INTO control.platform_recovery_operator_grants(grant_id,scope_id) VALUES(v_grant,org);
 IF control.resolve_initial_contact_approver(admin,'actor','device',auth,business,'a') IS NOT NULL
 THEN RAISE EXCEPTION 'Recovery grant implicitly approved contact'; END IF;
 INSERT INTO control.initial_contact_approver_grants(grant_id,scope_id) VALUES(v_grant,org),(v_grant,'00000000-0000-0000-0000-000000000000');
 IF has_table_privilege('platform_contact_approval_fixture','control.initial_security_contact_candidates','INSERT')
 OR has_function_privilege('platform_contact_approval_fixture','control.record_initial_verified_security_contact(text,text,text,uuid)','EXECUTE')
 OR has_function_privilege('platform_contact_approval_fixture','control.issue_initial_contact_challenge(uuid,text,text,text,timestamptz,boolean,bytea)','EXECUTE')
 OR has_function_privilege('platform_runtime','control.approve_initial_security_contact(uuid,text,text,text,timestamptz,text,text,text)','EXECUTE')
 THEN RAISE EXCEPTION 'Approval capability not isolated'; END IF;
 SET LOCAL ROLE platform_contact_approval_fixture;
 IF control.resolve_initial_contact_approver(admin,'actor','device',auth,business,'a') IS DISTINCT FROM actor
 OR control.resolve_initial_contact_approver(admin,'actor','wrong',auth,business,'a') IS NOT NULL
 OR control.resolve_initial_contact_approver(admin,'actor','device',auth-interval '1 second',business,'a') IS NOT NULL
 OR control.resolve_initial_contact_approver(admin,'actor','device',auth,business,'b') IS NOT NULL
 OR control.resolve_initial_contact_approver(admin,'actor','device',auth,admin,'actor') IS NOT NULL
 OR control.approve_initial_security_contact(candidate,admin,'actor','device',auth,business,'a','bad address')
 THEN RAISE EXCEPTION 'Approval scope or session boundary failed'; END IF;
 IF NOT control.approve_initial_security_contact(candidate,admin,'actor','device',auth,business,'a','a@example.invalid')
 THEN RAISE EXCEPTION 'Approved candidate not recorded'; END IF;
 IF NOT control.approve_initial_security_contact(candidate,admin,'actor','device',auth,business,'a','a@example.invalid')
 OR control.approve_initial_security_contact(candidate,admin,'actor','device',auth,business,'a','changed@example.invalid')
 OR control.approve_initial_security_contact(gen_random_uuid(),admin,'actor','device',auth,business,'a','a@example.invalid')
 THEN RAISE EXCEPTION 'Approval replay or replacement boundary failed'; END IF;
 RESET ROLE;
 IF (SELECT count(*) FROM control.initial_security_contact_candidates c WHERE c.issuer=business AND c.subject='a'
 AND c.id=candidate AND c.approved_by_session_id=actor AND c.email='a@example.invalid')<>1
 OR EXISTS(SELECT 1 FROM control.identity_security_contacts c WHERE c.issuer=business)
 THEN RAISE EXCEPTION 'Approval incorrectly verified contact or lost actor evidence'; END IF;
 DELETE FROM control.initial_contact_approver_grants g WHERE g.grant_id=v_grant AND g.scope_id=org;
 SET LOCAL ROLE platform_contact_approval_fixture;
 IF control.approve_initial_security_contact(candidate,admin,'actor','device',auth,business,'a','a@example.invalid')
 THEN RAISE EXCEPTION 'Revoked approver replay accepted'; END IF;
 RESET ROLE;
END
$test$;
ROLLBACK;
