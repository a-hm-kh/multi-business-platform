-- Rollback-only PostgreSQL enrollment acceptance checks, no real user data.
BEGIN;
DO $test$
DECLARE
 oa uuid:=gen_random_uuid(); ob uuid:=gen_random_uuid(); inactive uuid:=gen_random_uuid();
 actor uuid:=gen_random_uuid(); actor_b uuid:=gen_random_uuid(); other_actor uuid:=gen_random_uuid(); legacy uuid:=gen_random_uuid(); revoked_grant uuid:=gen_random_uuid();
 req uuid:=gen_random_uuid(); duplicate_req uuid:=gen_random_uuid(); cancelled uuid:=gen_random_uuid();
 actor_session uuid; actor_b_session uuid; ungranted_session uuid; legacy_bound uuid:=gen_random_uuid(); revoked_session_req uuid:=gen_random_uuid(); expired uuid:=gen_random_uuid(); denied uuid:=gen_random_uuid(); suspended_req uuid:=gen_random_uuid(); account uuid;
 iss text:='https://enrollment.invalid';
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES (oa,'Enrollment A','restaurant','active','USD','UTC','en'),
        (ob,'Enrollment B','restaurant','active','USD','UTC','en'),
        (inactive,'Enrollment inactive','restaurant','suspended','USD','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(actor,oa,true),(actor_b,ob,true),(other_actor,oa,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(actor,oa,true),(actor_b,ob,true),(other_actor,oa,true);
 INSERT INTO control.enrollment_approver_grants(account_id,organization_id) VALUES(actor,oa),(actor_b,ob);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES
 (iss,'actor',actor,true),(iss,'actor_b',actor_b,true),(iss,'other_actor',other_actor,true);
 actor_session:=control.issue_customer_session(iss,'actor','approver-device',oa, date_trunc('second',transaction_timestamp()));
 actor_b_session:=control.issue_customer_session(iss,'actor_b','approver-device',ob, date_trunc('second',transaction_timestamp()));
 ungranted_session:=control.issue_customer_session(iss,'other_actor','approver-device',oa, date_trunc('second',transaction_timestamp()));
 IF actor_session IS NULL OR actor_b_session IS NULL OR ungranted_session IS NULL THEN RAISE EXCEPTION 'Approver session fixture failed'; END IF;
 INSERT INTO control.approved_enrollments(request_id,organization_id,approved_by,approved_at,expires_at,target_issuer,target_subject)
 VALUES(legacy_bound,oa,actor,clock_timestamp(),clock_timestamp()+interval '1 day',iss,'legacy-bound');
 -- Historical approvals cannot be silently rebound.
 INSERT INTO control.approved_enrollments(request_id,organization_id,approved_by,approved_at,expires_at)
 VALUES(legacy,oa,actor,clock_timestamp(),clock_timestamp()+interval '1 day');
 IF to_regprocedure('control.approve_customer_enrollment(uuid,uuid,uuid)') IS NOT NULL
 OR to_regprocedure('control.approve_customer_enrollment(uuid,uuid,uuid,text,text)') IS NOT NULL
 OR to_regprocedure('control.cancel_customer_enrollment(uuid,uuid,uuid)') IS NOT NULL
 OR has_function_privilege('platform_enrollment_writer','control.resolve_enrollment_approver(text,text,text,uuid)','EXECUTE')
 OR has_table_privilege('platform_enrollment_writer','control.enrollment_approver_grants','INSERT')
 OR has_function_privilege('platform_enrollment_writer','control.can_approve_enrollment(uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_runtime','control.approve_customer_enrollment(uuid,uuid,text,text,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_session_writer','control.stage_customer_enrollment(uuid,uuid,text,text)','EXECUTE')
 OR has_function_privilege('platform_runtime','control.cancel_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_table_privilege('platform_enrollment_writer','control.approved_enrollments','SELECT')
 OR has_table_privilege('platform_enrollment_writer','control.identity_accounts','INSERT')
 OR has_table_privilege('platform_enrollment_writer','control.external_identities','UPDATE')
 OR has_function_privilege('platform_enrollment_writer','control.issue_customer_session(text,text,text,uuid,timestamptz)','EXECUTE')
 OR NOT has_function_privilege('platform_enrollment_writer','control.stage_customer_enrollment(uuid,uuid,text,text)','EXECUTE')
 THEN RAISE EXCEPTION 'Enrollment privilege isolation failed'; END IF;
 SET LOCAL ROLE platform_enrollment_writer;
 IF control.stage_customer_enrollment(req,oa,iss,'person-A') IS NOT NULL
 OR control.approve_customer_enrollment(req,inactive,iss,'actor','approver-device',iss,'person-A')
 OR control.approve_customer_enrollment(req,oa,iss,NULL,'approver-device',iss,'person-A')
 OR NOT control.approve_customer_enrollment(req,oa,iss,'actor','approver-device',iss,'person-A')
 OR NOT control.approve_customer_enrollment(req,oa,iss,'actor','approver-device',iss,'person-A')
 OR control.approve_customer_enrollment(req,ob,iss,'actor','approver-device',iss,'person-A')
 OR control.approve_customer_enrollment(denied,oa,iss,'other_actor','approver-device',iss,'person-A')
 OR control.approve_customer_enrollment(denied,ob,iss,'actor','approver-device',iss,'person-A')
 OR control.approve_customer_enrollment(req,oa,iss,'other_actor','approver-device',iss,'person-A')
 OR control.approve_customer_enrollment(legacy_bound,oa,iss,'actor','approver-device',iss,'legacy-bound')
 OR control.stage_customer_enrollment(legacy_bound,oa,iss,'legacy-bound') IS NOT NULL
 OR control.approve_customer_enrollment(denied,oa,iss,'actor','missing-session',iss,'person-A')
 OR control.approve_customer_enrollment(legacy,oa,iss,'actor','approver-device',iss,'person-A')
 OR control.stage_customer_enrollment(legacy,oa,iss,'person-A') IS NOT NULL
 OR control.approve_customer_enrollment(req,oa,iss,'actor','approver-device',iss,'person-B')
 OR control.approve_customer_enrollment(req,oa,iss,'actor','approver-device',iss,' ')
 OR control.stage_customer_enrollment(req,oa,iss,'person-B') IS NOT NULL
 OR control.stage_customer_enrollment(req,oa,iss,'person-a') IS NOT NULL
 OR control.stage_customer_enrollment(req,oa,'https://different.invalid','person-A') IS NOT NULL
 OR control.stage_customer_enrollment(req,ob,iss,'person-A') IS NOT NULL
 OR control.stage_customer_enrollment(req,oa,iss,'   ') IS NOT NULL
 THEN RAISE EXCEPTION 'Approval validation failed'; END IF;
 account:=control.stage_customer_enrollment(req,oa,iss,'person-A');
 IF account IS NULL OR control.stage_customer_enrollment(req,oa,iss,'person-A') IS DISTINCT FROM account
 OR control.stage_customer_enrollment(req,oa,iss,'person-a') IS NOT NULL
 OR control.cancel_customer_enrollment(req,oa,iss,'actor','approver-device')
 THEN RAISE EXCEPTION 'Staging retry or conflict failed'; END IF;
 IF NOT control.approve_customer_enrollment(duplicate_req,ob,iss,'actor_b','approver-device',iss,'person-A')
 OR control.stage_customer_enrollment(duplicate_req,ob,iss,'person-A') IS NOT NULL
 THEN RAISE EXCEPTION 'Provider identity collision was accepted'; END IF;
 IF NOT control.approve_customer_enrollment(cancelled,oa,iss,'actor','approver-device',iss,'person-C')
 OR control.cancel_customer_enrollment(cancelled,ob,iss,'actor','approver-device')
 OR NOT control.cancel_customer_enrollment(cancelled,oa,iss,'actor','approver-device')
 OR NOT control.cancel_customer_enrollment(cancelled,oa,iss,'actor','approver-device')
 OR control.cancel_customer_enrollment(cancelled,oa,iss,'other_actor','approver-device')
 OR control.approve_customer_enrollment(cancelled,oa,iss,'actor','approver-device',iss,'person-C')
 OR control.stage_customer_enrollment(cancelled,oa,iss,'person-C') IS NOT NULL
 THEN RAISE EXCEPTION 'Cancellation lifecycle failed'; END IF;
 IF NOT control.approve_customer_enrollment(revoked_grant,oa,iss,'actor','approver-device',iss,'person-R')
 THEN RAISE EXCEPTION 'Grant prerequisite failed'; END IF;
 RESET ROLE;
 DELETE FROM control.enrollment_approver_grants WHERE account_id=actor AND organization_id=oa;
 SET LOCAL ROLE platform_enrollment_writer;
 IF control.stage_customer_enrollment(revoked_grant,oa,iss,'person-R') IS NOT NULL
 OR control.approve_customer_enrollment(revoked_grant,oa,iss,'actor','approver-device',iss,'person-R')
 THEN RAISE EXCEPTION 'Revoked approver grant accepted'; END IF;
 RESET ROLE;
 INSERT INTO control.enrollment_approver_grants(account_id,organization_id) VALUES(actor,oa);
 SET LOCAL ROLE platform_enrollment_writer;
 IF NOT control.approve_customer_enrollment(suspended_req,oa,iss,'actor','approver-device',iss,'person-S') THEN RAISE EXCEPTION 'Suspension test approval failed'; END IF;
 RESET ROLE;
 UPDATE control.identity_accounts SET is_active=false WHERE id=actor;
 SET LOCAL ROLE platform_enrollment_writer;
 IF control.stage_customer_enrollment(suspended_req,oa,iss,'person-S') IS NOT NULL
 OR control.approve_customer_enrollment(denied,oa,iss,'actor','approver-device',iss,'person-S')
 THEN RAISE EXCEPTION 'Suspended approver accepted'; END IF;
 RESET ROLE;
 UPDATE control.identity_accounts SET is_active=true WHERE id=actor;
 -- Suspension revokes the existing session; reactivation must not revive it.
 SET LOCAL ROLE platform_enrollment_writer;
 IF control.approve_customer_enrollment(revoked_session_req,oa,iss,'actor','approver-device',iss,'person-R')
 OR control.cancel_customer_enrollment(suspended_req,oa,iss,'actor','approver-device')
 THEN RAISE EXCEPTION 'Revoked approver session reused'; END IF;
 RESET ROLE;
 IF (SELECT count(*) FROM control.identity_accounts WHERE organization_id IN (oa,ob,inactive))<>4
 OR NOT EXISTS (SELECT 1 FROM control.identity_accounts WHERE id=account AND organization_id=oa AND NOT is_active)
 OR NOT EXISTS (SELECT 1 FROM control.organization_memberships WHERE account_id=account AND organization_id=oa AND NOT is_active)
 OR NOT EXISTS (SELECT 1 FROM control.external_identities WHERE account_id=account AND issuer=iss AND subject='person-A' AND NOT is_active)
 OR NOT EXISTS (SELECT 1 FROM control.approved_enrollments WHERE request_id=req AND account_id=account AND approved_by=actor AND target_issuer=iss AND target_subject='person-A' AND approved_session_id=actor_session AND staged_at IS NOT NULL)
 OR EXISTS (SELECT 1 FROM control.approved_enrollments WHERE request_id IN (denied,revoked_session_req))
 OR EXISTS (SELECT 1 FROM control.approved_enrollments WHERE request_id IN (duplicate_req,revoked_grant,suspended_req) AND account_id IS NOT NULL)
 OR NOT EXISTS (SELECT 1 FROM control.approved_enrollments WHERE request_id=cancelled AND cancelled_by=actor AND cancelled_session_id=actor_session AND cancelled_at IS NOT NULL)
 THEN RAISE EXCEPTION 'Inactive account or approval audit mismatch'; END IF;
 IF control.issue_customer_session(iss,'person-A','device',oa, date_trunc('second',transaction_timestamp())) IS NOT NULL
 THEN RAISE EXCEPTION 'Staged account obtained a session'; END IF;
 -- Simulated elapsed time solely for the expiration boundary.
 actor_session:=control.issue_customer_session(iss,'actor','new-approver-device',oa, date_trunc('second',transaction_timestamp()));
 IF actor_session IS NULL THEN RAISE EXCEPTION 'New approver session missing'; END IF;
 INSERT INTO control.approved_enrollments(request_id,organization_id,approved_by,approved_at,expires_at,target_issuer,target_subject,approved_session_id)
 VALUES(expired,oa,actor,clock_timestamp()-interval '2 days',clock_timestamp()-interval '1 day',iss,'person-E',actor_session);
 SET LOCAL ROLE platform_enrollment_writer;
 IF control.stage_customer_enrollment(expired,oa,iss,'person-E') IS NOT NULL
 OR control.approve_customer_enrollment(expired,oa,iss,'actor','new-approver-device',iss,'person-E')
 THEN RAISE EXCEPTION 'Expired approval was revived'; END IF;
 RESET ROLE;
 IF (SELECT count(*) FROM control.identity_accounts WHERE organization_id IN (oa,ob,inactive))<>4
 THEN RAISE EXCEPTION 'Rejected staging left partial account'; END IF;
END
$test$;
ROLLBACK;
