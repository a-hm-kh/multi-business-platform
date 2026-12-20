-- Independent organization account and suspension tests; disposable transaction only.
BEGIN;
DO $test$
DECLARE
 a uuid := gen_random_uuid(); b uuid := gen_random_uuid(); spare uuid := gen_random_uuid();
 oa uuid := gen_random_uuid(); ob uuid := gen_random_uuid();
 s1 uuid; s2 uuid; s3 uuid;
 iss text := 'https://account-policy.invalid';
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES (oa,'Independent A','restaurant','active','USD','UTC','en'),
        (ob,'Independent B','restaurant','active','USD','UTC','en');
 INSERT INTO control.identity_accounts(id,is_active) VALUES (a,true),(b,true),(spare,false);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES (a,oa,true),(b,ob,true),(spare,oa,false);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active)
 VALUES (iss,'person-A',a,true),(iss,'person-B',b,true);
 BEGIN
  INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES (a,ob,true);
  RAISE EXCEPTION 'Multiple organization membership accepted';
 EXCEPTION WHEN unique_violation OR foreign_key_violation THEN NULL;
 END;
 BEGIN
  UPDATE control.identity_accounts SET organization_id=ob WHERE id=a;
  RAISE EXCEPTION 'Account reassignment accepted';
 EXCEPTION WHEN check_violation THEN NULL;
 END;
 BEGIN
  DELETE FROM control.organization_memberships WHERE account_id=spare;
  INSERT INTO control.organization_memberships(account_id,organization_id) VALUES (spare,ob);
  RAISE EXCEPTION 'Deleted membership allowed reassignment';
 EXCEPTION WHEN foreign_key_violation THEN NULL;
 END;
 BEGIN
  INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES (iss,'person-A',b,true);
  RAISE EXCEPTION 'Provider identity shared across organizations';
 EXCEPTION WHEN unique_violation THEN NULL;
 END;
 s1 := control.issue_customer_session(iss,'person-A','device1',oa, date_trunc('second',transaction_timestamp()));
 s2 := control.issue_customer_session(iss,'person-A','device2',oa, date_trunc('second',transaction_timestamp()));
 s3 := control.issue_customer_session(iss,'person-B','device1',ob, date_trunc('second',transaction_timestamp()));
 IF s1 IS NULL OR s2 IS NULL OR s3 IS NULL OR s1=s2 OR s1=s3 THEN RAISE EXCEPTION 'Independent/device issuance failed'; END IF;
 IF control.issue_customer_session(iss,'person-A','device3',ob, date_trunc('second',transaction_timestamp())) IS NOT NULL OR
    control.issue_customer_session(iss,'person-B','device3',oa, date_trunc('second',transaction_timestamp())) IS NOT NULL THEN
  RAISE EXCEPTION 'Cross-organization issuance accepted';
 END IF;
 IF EXISTS (SELECT 1 FROM control.customer_sessions WHERE id IN (s1,s2,s3)
 AND (authenticated_at IS DISTINCT FROM date_trunc('second',transaction_timestamp()) OR expires_at IS DISTINCT FROM authenticated_at+interval '12 hours')) THEN
  RAISE EXCEPTION 'Uniform original-authentication deadline missing';
 END IF;
 IF control.issue_customer_session(iss,'person-A','device1',oa,date_trunc('second',transaction_timestamp())-interval '1 second') IS NOT NULL
 OR control.issue_customer_session(iss,'person-A','expired',oa,clock_timestamp()-interval '12 hours') IS NOT NULL
 OR control.issue_customer_session(iss,'person-A','future',oa,clock_timestamp()+interval '1 hour') IS NOT NULL THEN
  RAISE EXCEPTION 'Changed, expired or future authentication accepted';
 END IF;
 IF control.issue_customer_session(iss,'person-A','device1',oa,date_trunc('second',transaction_timestamp())) IS DISTINCT FROM s1
 OR control.issue_customer_session(iss,'person-B','device1',ob,date_trunc('second',transaction_timestamp())) IS DISTINCT FROM s3 THEN
  RAISE EXCEPTION 'Exact authenticated session retry failed';
 END IF;
 -- The old signature cannot create or renew any session.
 IF control.issue_customer_session(iss,'person-A','legacy',oa) IS NOT NULL
 OR has_function_privilege('platform_session_writer','control.issue_customer_session(text,text,text,uuid)','EXECUTE') THEN
  RAISE EXCEPTION 'Legacy issuance bypass remains';
 END IF;
 BEGIN
  UPDATE control.customer_sessions SET expires_at=expires_at+interval '1 second' WHERE id=s1;
  RAISE EXCEPTION 'Deadline extension accepted';
 EXCEPTION WHEN check_violation THEN NULL;
 END;
 BEGIN
  UPDATE control.customer_sessions SET authenticated_at=authenticated_at+interval '1 second' WHERE id=s1;
  RAISE EXCEPTION 'Original authentication was modified';
 EXCEPTION WHEN check_violation THEN NULL;
 END;
 UPDATE control.identity_accounts SET is_active=false WHERE id=a;
 IF (SELECT count(*) FROM control.customer_sessions WHERE id IN (s1,s2) AND revoked_at IS NOT NULL)<>2
 OR NOT EXISTS (SELECT 1 FROM control.customer_sessions WHERE id=s3 AND revoked_at IS NULL)
 OR (SELECT count(*) FROM control.session_lifecycle_audit WHERE session_id IN (s1,s2) AND event_type='revoked')<>2
 OR NOT EXISTS (SELECT 1 FROM control.account_state_audit WHERE account_id=a AND organization_id=oa AND event_type='suspended')
 OR EXISTS (SELECT 1 FROM control.account_state_audit WHERE account_id=b) THEN
  RAISE EXCEPTION 'Suspension isolation or audit failed';
 END IF;
 IF control.issue_customer_session(iss,'person-A','device4',oa, date_trunc('second',transaction_timestamp())) IS NOT NULL OR
    control.issue_customer_session(iss,'person-B','device1',ob, date_trunc('second',transaction_timestamp())) IS DISTINCT FROM s3 THEN
  RAISE EXCEPTION 'Suspension affected incorrect account';
 END IF;
 UPDATE control.identity_accounts SET is_active=true WHERE id=a;
 IF control.issue_customer_session(iss,'person-A','device1',oa, date_trunc('second',transaction_timestamp())) IS NOT NULL OR
    control.issue_customer_session(iss,'person-A','device2',oa, date_trunc('second',transaction_timestamp())) IS NOT NULL THEN
  RAISE EXCEPTION 'Reactivation revived revoked sessions';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM control.account_state_audit WHERE account_id=a AND event_type='reactivated') THEN
  RAISE EXCEPTION 'Reactivation audit missing';
 END IF;
END
$test$;
ROLLBACK;
