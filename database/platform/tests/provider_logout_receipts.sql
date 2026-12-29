-- Disposable transaction. Exercise the actual scoped capability, not a mock.
BEGIN;
DO $guard$
BEGIN
 IF EXISTS (SELECT 1 FROM control.identity_accounts) OR EXISTS (SELECT 1 FROM control.organizations)
 OR EXISTS (SELECT 1 FROM control.provider_logout_receipts) THEN
  RAISE EXCEPTION 'Logout receipt test requires empty registry';
 END IF;
END
$guard$;
INSERT INTO control.identity_accounts(id,is_active) VALUES
 ('00000000-0000-4000-8000-000000000001',true),('00000000-0000-4000-8000-000000000002',true);
INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language) VALUES
 ('10000000-0000-4000-8000-000000000001','Receipt A','restaurant','active','USD','UTC','en'),
 ('10000000-0000-4000-8000-000000000002','Receipt B','restaurant','active','USD','UTC','en');
INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES
 ('00000000-0000-4000-8000-000000000001','10000000-0000-4000-8000-000000000001',true),
 ('00000000-0000-4000-8000-000000000002','10000000-0000-4000-8000-000000000002',true);
INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES
 ('https://receipt.invalid','subject-a','00000000-0000-4000-8000-000000000001',true),
 ('https://receipt.invalid','subject-b','00000000-0000-4000-8000-000000000002',true);
SET LOCAL ROLE platform_session_writer;
DO $test$
DECLARE
 i text := 'https://receipt.invalid';
 oa uuid := '10000000-0000-4000-8000-000000000001';
 ob uuid := '10000000-0000-4000-8000-000000000002';
 a uuid; b uuid; c uuid;
BEGIN
 a := control.issue_customer_session(i,'subject-a','device-1',oa, date_trunc('second',transaction_timestamp()));
 b := control.issue_customer_session(i,'subject-a','device-2',oa, date_trunc('second',transaction_timestamp()));
 c := control.issue_customer_session(i,'subject-b','device-1',ob, date_trunc('second',transaction_timestamp()));
 IF a IS NULL OR b IS NULL OR c IS NULL THEN RAISE EXCEPTION 'Fixture issuance failed'; END IF;
 IF NOT control.apply_provider_logout_event(i,'subject-a','device-1','event-1')
 OR NOT control.apply_provider_logout_event(i,'subject-a','device-1','event-1') THEN
  RAISE EXCEPTION 'First event or exact retry failed';
 END IF;
 IF control.apply_provider_logout_event(i,'subject-b','device-1','event-1')
 OR control.apply_provider_logout_event(i,'subject-a','device-2','event-1')
 OR control.apply_provider_logout_event(i,'subject-a','device-1',' ') THEN
  RAISE EXCEPTION 'Conflicting or invalid event accepted';
 END IF;
 IF control.issue_customer_session(i,'subject-a','device-1',oa, date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR control.issue_customer_session(i,'subject-a','device-2',oa, date_trunc('second',transaction_timestamp())) IS DISTINCT FROM b
 OR control.issue_customer_session(i,'subject-b','device-1',ob, date_trunc('second',transaction_timestamp())) IS DISTINCT FROM c THEN
  RAISE EXCEPTION 'Targeted revocation or isolation failed';
 END IF;
 -- A second distinct event for the same session is harmless.
 IF NOT control.apply_provider_logout_event(i,'subject-a','device-1','event-2') THEN
  RAISE EXCEPTION 'Repeated logout with distinct event id failed';
 END IF;
 IF NOT control.apply_provider_logout_event(i,'subject-a','before','event-3')
 OR control.issue_customer_session(i,'subject-a','before',oa, date_trunc('second',transaction_timestamp())) IS NOT NULL THEN
  RAISE EXCEPTION 'Logout-before-issuance failed';
 END IF;
 -- Roll back a successful event within a subtransaction; receipt and effects
 -- must both disappear. A fresh event may then be applied later.
 BEGIN
  IF NOT control.apply_provider_logout_event(i,'subject-a','device-2','rollback-event') THEN
   RAISE EXCEPTION 'Rollback fixture failed';
  END IF;
  RAISE EXCEPTION 'Intentional rollback' USING ERRCODE='P9001';
 EXCEPTION WHEN SQLSTATE 'P9001' THEN NULL;
 END;
 IF control.issue_customer_session(i,'subject-a','device-2',oa, date_trunc('second',transaction_timestamp())) IS DISTINCT FROM b THEN
  RAISE EXCEPTION 'Rolled back revocation persisted';
 END IF;
 BEGIN
  DELETE FROM control.provider_logout_receipts WHERE false;
  RAISE EXCEPTION 'Writer can delete receipt';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
END
$test$;
RESET ROLE;
DO $verify$
BEGIN
 IF (SELECT count(*) FROM control.provider_logout_receipts)<>3
 OR EXISTS (SELECT 1 FROM control.provider_logout_receipts WHERE event_id='rollback-event')
 OR (SELECT count(*) FROM control.provider_session_logout_barriers)<>2
 OR (SELECT count(*) FROM control.session_lifecycle_audit WHERE event_type='revoked')<>1
 OR (SELECT count(*) FROM control.customer_sessions WHERE revoked_at IS NOT NULL)<>1 THEN
  RAISE EXCEPTION 'Receipt, barrier or audit atomicity failed';
 END IF;
END
$verify$;
SET LOCAL ROLE platform_runtime;
DO $deny$
BEGIN
 BEGIN
  PERFORM control.apply_provider_logout_event('https://receipt.invalid','subject-a','device-2','forbidden');
  RAISE EXCEPTION 'Runtime can apply event';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
  PERFORM count(*) FROM control.provider_logout_receipts;
  RAISE EXCEPTION 'Runtime can read receipt';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
END
$deny$;
RESET ROLE;
-- DEC-027 isolation proof, not an actual cleanup policy. Remove only synthetic
-- historical receipts inside this rollback-only fixture. Keep denial state.
DELETE FROM control.provider_logout_receipts WHERE issuer='https://receipt.invalid';
SET LOCAL ROLE platform_session_writer;
DO $retention$
DECLARE
 i text := 'https://receipt.invalid';
 oa uuid := '10000000-0000-4000-8000-000000000001';
 ob uuid := '10000000-0000-4000-8000-000000000002';
BEGIN
 IF control.issue_customer_session(i,'subject-a','device-1',oa, date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR control.issue_customer_session(i,'subject-a','before',oa, date_trunc('second',transaction_timestamp())) IS NOT NULL THEN
  RAISE EXCEPTION 'Removing receipt history revived a revoked or barred session';
 END IF;
 IF control.issue_customer_session(i,'subject-a','device-2',oa, date_trunc('second',transaction_timestamp())) IS NULL
 OR control.issue_customer_session(i,'subject-b','device-1',ob, date_trunc('second',transaction_timestamp())) IS NULL THEN
  RAISE EXCEPTION 'Removing receipt history affected unrelated sessions';
 END IF;
 IF NOT control.apply_provider_logout_event(i,'subject-a','device-1','event-1')
 OR NOT control.apply_provider_logout_event(i,'subject-a','before','event-3')
 OR control.issue_customer_session(i,'subject-a','device-1',oa, date_trunc('second',transaction_timestamp())) IS NOT NULL
 OR control.issue_customer_session(i,'subject-a','before',oa, date_trunc('second',transaction_timestamp())) IS NOT NULL THEN
  RAISE EXCEPTION 'Replaying a previously processed event revived a session';
 END IF;
END
$retention$;
RESET ROLE;
DO $retention_verify$
BEGIN
 IF (SELECT count(*) FROM control.provider_logout_receipts)<>2
 OR (SELECT count(*) FROM control.provider_session_logout_barriers)<>2
 OR (SELECT count(*) FROM control.session_lifecycle_audit WHERE event_type='revoked')<>1
 OR (SELECT count(*) FROM control.customer_sessions WHERE revoked_at IS NOT NULL)<>1 THEN
  RAISE EXCEPTION 'Receipt history deletion changed durable revocation state or audit';
 END IF;
END
$retention_verify$;
ROLLBACK;
