BEGIN;
CREATE ROLE platform_owner_mfa_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_owner_mfa_fixture;
GRANT EXECUTE ON FUNCTION control.issue_owner_customer_session(text,text,text,uuid,timestamptz) TO platform_owner_mfa_fixture;
DO $test$
DECLARE iss text:='http://127.0.0.1:5081/realms/business';
 org uuid:=gen_random_uuid(); other_org uuid:=gen_random_uuid(); owner_id uuid:=gen_random_uuid(); employee_id uuid:=gen_random_uuid();
 old_session uuid; owner_session uuid; employee_session uuid; old_auth timestamptz:=date_trunc('second',clock_timestamp())-interval '1 hour';
 fresh_auth timestamptz;
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(org,'Owner MFA fixture','restaurant','active','EUR','UTC','en'),(other_org,'Other fixture','restaurant','active','EUR','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(owner_id,org,true),(employee_id,org,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(owner_id,org,true),(employee_id,org,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(iss,'owner-mfa-fixture',owner_id,true),(iss,'owner-employee-fixture',employee_id,true);
 old_session:=control.issue_customer_session(iss,'owner-mfa-fixture','old',org,old_auth);
 employee_session:=control.issue_customer_session(iss,'owner-employee-fixture','employee',org,old_auth);
 IF old_session IS NULL OR employee_session IS NULL THEN RAISE EXCEPTION 'Fixture issuance failed'; END IF;
 UPDATE control.identity_accounts SET owner_mfa_required_since=old_auth WHERE id=owner_id;
 IF NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=old_session AND revoked_at IS NOT NULL)
 OR (SELECT owner_mfa_required_since FROM control.identity_accounts WHERE id=owner_id)<=old_auth
 OR NOT EXISTS(SELECT 1 FROM control.session_lifecycle_audit WHERE session_id=old_session AND event_type='revoked')
 THEN RAISE EXCEPTION 'Designation did not revoke prior sessions'; END IF;
 BEGIN
  UPDATE control.identity_accounts SET owner_mfa_required_since=NULL WHERE id=owner_id;
  RAISE EXCEPTION 'Owner designation weakened';
 EXCEPTION WHEN check_violation THEN NULL;
 END;
 PERFORM pg_sleep(1.1);
 fresh_auth:=date_trunc('second',clock_timestamp());
 IF control.issue_customer_session(iss,'owner-mfa-fixture','low',org,fresh_auth) IS NOT NULL
 OR control.issue_customer_session(iss,'owner-mfa-fixture','old',org,old_auth) IS NOT NULL
 OR control.issue_ordinary_customer_session(org,iss,'owner-mfa-fixture','ordinary',fresh_auth) IS NOT NULL
 OR has_function_privilege('platform_session_writer','control.issue_owner_customer_session(text,text,text,uuid,timestamptz)','EXECUTE')
 OR has_function_privilege('platform_owner_mfa_fixture','control.issue_customer_session_with_assurance(text,text,text,uuid,timestamptz,boolean)','EXECUTE')
 OR has_function_privilege('platform_owner_mfa_fixture','control.issue_customer_session(text,text,text,uuid,timestamptz)','EXECUTE')
 THEN RAISE EXCEPTION 'Ordinary owner issuance or capability bypass'; END IF;
 SET LOCAL ROLE platform_owner_mfa_fixture;
 IF control.issue_owner_customer_session(iss,'owner-mfa-fixture','unseen-old',org,old_auth) IS NOT NULL
 OR control.issue_owner_customer_session(iss,'owner-mfa-fixture','wrong-org',other_org,fresh_auth) IS NOT NULL
 OR control.issue_owner_customer_session(iss,'owner-employee-fixture','employee-mfa',org,fresh_auth) IS NOT NULL
 THEN RAISE EXCEPTION 'Wrong owner MFA scope or prior authentication accepted'; END IF;
 owner_session:=control.issue_owner_customer_session(iss,'owner-mfa-fixture','fresh',org,fresh_auth);
 IF owner_session IS NULL THEN RAISE EXCEPTION 'Fresh owner issuance denied'; END IF;
 IF control.issue_owner_customer_session(iss,'owner-mfa-fixture','fresh',org,fresh_auth) IS DISTINCT FROM owner_session
 OR control.issue_owner_customer_session(iss,'owner-mfa-fixture','fresh',org,fresh_auth-interval '1 second') IS NOT NULL
 THEN RAISE EXCEPTION 'Owner session binding changed'; END IF;
 RESET ROLE;
 IF NOT EXISTS(SELECT 1 FROM control.customer_sessions WHERE id=owner_session AND owner_mfa_verified AND expires_at=authenticated_at+interval '12 hours')
 OR EXISTS(SELECT 1 FROM control.resolve_account_operation_actor(org,iss,'owner-mfa-fixture','fresh',fresh_auth))
 OR NOT EXISTS(SELECT 1 FROM control.resolve_account_operation_actor(org,iss,'owner-employee-fixture','employee',old_auth))
 THEN RAISE EXCEPTION 'Owner assurance evidence or ordinary isolation failed'; END IF;
 INSERT INTO control.account_manager_grants(account_id,organization_id) VALUES(employee_id,org);
 IF control.can_manage_ordinary_account(org,employee_id,owner_id)
 THEN RAISE EXCEPTION 'Ordinary manager can manage owner'; END IF;
 BEGIN
  UPDATE control.customer_sessions SET owner_mfa_verified=true WHERE id=employee_session;
  RAISE EXCEPTION 'Ordinary session upgraded';
 EXCEPTION WHEN check_violation THEN NULL;
 END;
 IF NOT control.revoke_customer_session(iss,'owner-mfa-fixture','fresh')
 THEN RAISE EXCEPTION 'Owner revoke failed'; END IF;
 IF control.issue_owner_customer_session(iss,'owner-mfa-fixture','fresh',org,fresh_auth) IS NOT NULL
 THEN RAISE EXCEPTION 'Revoked owner session revived'; END IF;
END
$test$;
ROLLBACK;
