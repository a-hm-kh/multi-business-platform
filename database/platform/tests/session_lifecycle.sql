-- Run only against an empty disposable control database as bootstrap.
BEGIN;
DO $guard$
BEGIN
 IF EXISTS (SELECT 1 FROM control.identity_accounts) OR EXISTS (SELECT 1 FROM control.organizations)
    OR EXISTS (SELECT 1 FROM control.session_lifecycle_audit) THEN
    RAISE EXCEPTION 'Session lifecycle fixture requires empty registry';
 END IF;
END
$guard$;
INSERT INTO control.identity_accounts(id,is_active) VALUES
 ('00000000-0000-4000-8000-000000000001',true),
 ('00000000-0000-4000-8000-000000000002',false);
INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language) VALUES
 ('10000000-0000-4000-8000-000000000001','Fixture A','restaurant','active','USD','UTC','en'),
 ('10000000-0000-4000-8000-000000000002','Fixture B','restaurant','active','USD','UTC','en'),
 ('10000000-0000-4000-8000-000000000003','Fixture C','restaurant','suspended','USD','UTC','en');
INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES
 ('00000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001',true),
 ('00000000-0000-4000-8000-000000000002','10000000-0000-4000-8000-000000000001',true);
INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES
 ('https://fixture.invalid','active','00000000-0000-4000-8000-000000000001',true),
 ('https://fixture.invalid','inactive-link','00000000-0000-4000-8000-000000000001',false),
 ('https://fixture.invalid','inactive-account','00000000-0000-4000-8000-000000000002',true);
SET LOCAL ROLE platform_session_writer;
DO $test$
DECLARE
  a uuid := '10000000-0000-4000-8000-000000000001';
  b uuid := '10000000-0000-4000-8000-000000000002';
  c uuid := '10000000-0000-4000-8000-000000000003';
  i text := 'https://fixture.invalid';
  s uuid;
BEGIN
  IF control.issue_customer_session(i,'unknown','s1',a, date_trunc('second',transaction_timestamp())) IS NOT NULL
     OR control.issue_customer_session(i,'inactive-link','s1',a, date_trunc('second',transaction_timestamp())) IS NOT NULL
     OR control.issue_customer_session(i,'inactive-account','s1',a, date_trunc('second',transaction_timestamp())) IS NOT NULL
     OR control.issue_customer_session(i,'active','s1',c, date_trunc('second',transaction_timestamp())) IS NOT NULL
     OR control.issue_customer_session(i,'active','s1',gen_random_uuid(), date_trunc('second',transaction_timestamp())) IS NOT NULL
     OR control.issue_customer_session(i,'active',' ',a, date_trunc('second',transaction_timestamp())) IS NOT NULL
     OR control.issue_customer_session(i,'active',NULL,a, date_trunc('second',transaction_timestamp())) IS NOT NULL
     OR control.issue_customer_session('https://other.invalid','active','s1',a, date_trunc('second',transaction_timestamp())) IS NOT NULL THEN
     RAISE EXCEPTION 'Invalid issuance accepted';
  END IF;
  s := control.issue_customer_session(i,'active','s1',a, date_trunc('second',transaction_timestamp()));
  IF s IS NULL OR control.issue_customer_session(i,'active','s1',a, date_trunc('second',transaction_timestamp())) IS DISTINCT FROM s THEN
     RAISE EXCEPTION 'Issue/idempotency failed';
  END IF;
  IF control.issue_customer_session(i,'active','s1',b, date_trunc('second',transaction_timestamp())) IS NOT NULL THEN
     RAISE EXCEPTION 'Existing provider session switched organization';
  END IF;
  IF control.revoke_customer_session(i,'active','unknown') OR
     NOT control.revoke_customer_session(i,'active','s1') OR
     NOT control.revoke_customer_session(i,'active','s1') THEN
     RAISE EXCEPTION 'Revocation/idempotency failed';
  END IF;
  IF control.issue_customer_session(i,'active','s1',a, date_trunc('second',transaction_timestamp())) IS NOT NULL THEN
     RAISE EXCEPTION 'Revoked session revived';
  END IF;
  IF control.issue_customer_session(i,'active','s2',a, date_trunc('second',transaction_timestamp())) IS NULL THEN
     RAISE EXCEPTION 'New provider session denied';
  END IF;
  BEGIN
     DELETE FROM control.customer_sessions WHERE false;
     RAISE EXCEPTION 'Direct writer DML allowed';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
     UPDATE control.session_lifecycle_audit SET event_type='issued' WHERE false;
     RAISE EXCEPTION 'Audit modification allowed';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$test$;
RESET ROLE;
DO $verify$
BEGIN
  IF (SELECT count(*) FROM control.customer_sessions) <> 2
     OR (SELECT count(*) FROM control.customer_session_bindings) <> 2
     OR (SELECT count(*) FROM control.session_lifecycle_audit WHERE event_type='issued') <> 2
     OR (SELECT count(*) FROM control.session_lifecycle_audit WHERE event_type='revoked') <> 1
     OR (SELECT count(*) FROM control.customer_sessions WHERE revoked_at IS NOT NULL) <> 1
     OR EXISTS (SELECT 1 FROM control.customer_sessions WHERE authenticated_at IS NULL OR expires_at IS DISTINCT FROM authenticated_at+interval '12 hours')
     OR EXISTS (SELECT 1 FROM pg_roles WHERE rolname='platform_session_writer' AND (rolcanlogin OR rolsuper OR rolcreaterole OR rolcreatedb)) THEN
     RAISE EXCEPTION 'Session lifecycle persistence, audit or privilege mismatch';
  END IF;
END
$verify$;
SET LOCAL ROLE platform_runtime;
DO $runtime$
BEGIN
  BEGIN
     PERFORM control.issue_customer_session('https://fixture.invalid','active','s3','10000000-0000-4000-8000-000000000001', date_trunc('second',transaction_timestamp()));
     RAISE EXCEPTION 'Ordinary runtime can issue session';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
     PERFORM control.revoke_customer_session('https://fixture.invalid','active','s2');
     RAISE EXCEPTION 'Ordinary runtime can revoke session';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$runtime$;
RESET ROLE;
ROLLBACK;
