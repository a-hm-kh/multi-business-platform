-- Rollback-only PostgreSQL enrollment acceptance checks, no real user data.
BEGIN;
DO $test$
DECLARE
 oa uuid:=gen_random_uuid(); ob uuid:=gen_random_uuid(); inactive uuid:=gen_random_uuid();
 actor uuid:=gen_random_uuid(); other_actor uuid:=gen_random_uuid();
 req uuid:=gen_random_uuid(); duplicate_req uuid:=gen_random_uuid(); cancelled uuid:=gen_random_uuid();
 expired uuid:=gen_random_uuid(); account uuid; before_count bigint;
 iss text:='https://enrollment.invalid';
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES (oa,'Enrollment A','restaurant','active','USD','UTC','en'),
        (ob,'Enrollment B','restaurant','active','USD','UTC','en'),
        (inactive,'Enrollment inactive','restaurant','suspended','USD','UTC','en');
 IF has_function_privilege('platform_runtime','control.approve_customer_enrollment(uuid,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_session_writer','control.stage_customer_enrollment(uuid,uuid,text,text)','EXECUTE')
 OR has_function_privilege('platform_runtime','control.cancel_customer_enrollment(uuid,uuid,uuid)','EXECUTE')
 OR has_table_privilege('platform_enrollment_writer','control.approved_enrollments','SELECT')
 OR has_table_privilege('platform_enrollment_writer','control.identity_accounts','INSERT')
 OR has_table_privilege('platform_enrollment_writer','control.external_identities','UPDATE')
 OR has_function_privilege('platform_enrollment_writer','control.issue_customer_session(text,text,text,uuid)','EXECUTE')
 OR NOT has_function_privilege('platform_enrollment_writer','control.stage_customer_enrollment(uuid,uuid,text,text)','EXECUTE')
 THEN RAISE EXCEPTION 'Enrollment privilege isolation failed'; END IF;
 SET LOCAL ROLE platform_enrollment_writer;
 IF control.stage_customer_enrollment(req,oa,iss,'person-A') IS NOT NULL
 OR control.approve_customer_enrollment(req,inactive,actor)
 OR control.approve_customer_enrollment(req,oa,NULL)
 OR NOT control.approve_customer_enrollment(req,oa,actor)
 OR NOT control.approve_customer_enrollment(req,oa,actor)
 OR control.approve_customer_enrollment(req,ob,actor)
 OR control.approve_customer_enrollment(req,oa,other_actor)
 OR control.stage_customer_enrollment(req,ob,iss,'person-A') IS NOT NULL
 OR control.stage_customer_enrollment(req,oa,iss,'   ') IS NOT NULL
 THEN RAISE EXCEPTION 'Approval validation failed'; END IF;
 account:=control.stage_customer_enrollment(req,oa,iss,'person-A');
 IF account IS NULL OR control.stage_customer_enrollment(req,oa,iss,'person-A') IS DISTINCT FROM account
 OR control.stage_customer_enrollment(req,oa,iss,'person-a') IS NOT NULL
 OR control.cancel_customer_enrollment(req,oa,actor)
 THEN RAISE EXCEPTION 'Staging retry or conflict failed'; END IF;
 IF NOT control.approve_customer_enrollment(duplicate_req,ob,actor)
 OR control.stage_customer_enrollment(duplicate_req,ob,iss,'person-A') IS NOT NULL
 THEN RAISE EXCEPTION 'Provider identity collision was accepted'; END IF;
 IF NOT control.approve_customer_enrollment(cancelled,oa,actor)
 OR control.cancel_customer_enrollment(cancelled,ob,actor)
 OR NOT control.cancel_customer_enrollment(cancelled,oa,actor)
 OR NOT control.cancel_customer_enrollment(cancelled,oa,actor)
 OR control.cancel_customer_enrollment(cancelled,oa,other_actor)
 OR control.approve_customer_enrollment(cancelled,oa,actor)
 OR control.stage_customer_enrollment(cancelled,oa,iss,'person-C') IS NOT NULL
 THEN RAISE EXCEPTION 'Cancellation lifecycle failed'; END IF;
 RESET ROLE;
 IF (SELECT count(*) FROM control.identity_accounts WHERE organization_id IN (oa,ob,inactive))<>1
 OR NOT EXISTS (SELECT 1 FROM control.identity_accounts WHERE id=account AND organization_id=oa AND NOT is_active)
 OR NOT EXISTS (SELECT 1 FROM control.organization_memberships WHERE account_id=account AND organization_id=oa AND NOT is_active)
 OR NOT EXISTS (SELECT 1 FROM control.external_identities WHERE account_id=account AND issuer=iss AND subject='person-A' AND NOT is_active)
 OR NOT EXISTS (SELECT 1 FROM control.approved_enrollments WHERE request_id=req AND account_id=account AND approved_by=actor AND staged_at IS NOT NULL)
 OR EXISTS (SELECT 1 FROM control.approved_enrollments WHERE request_id=duplicate_req AND account_id IS NOT NULL)
 OR NOT EXISTS (SELECT 1 FROM control.approved_enrollments WHERE request_id=cancelled AND cancelled_by=actor AND cancelled_at IS NOT NULL)
 THEN RAISE EXCEPTION 'Inactive account or approval audit mismatch'; END IF;
 IF control.issue_customer_session(iss,'person-A','device',oa) IS NOT NULL
 THEN RAISE EXCEPTION 'Staged account obtained a session'; END IF;
 -- Simulated elapsed time solely for the expiration boundary.
 INSERT INTO control.approved_enrollments(request_id,organization_id,approved_by,approved_at,expires_at)
 VALUES(expired,oa,actor,clock_timestamp()-interval '2 days',clock_timestamp()-interval '1 day');
 SET LOCAL ROLE platform_enrollment_writer;
 IF control.stage_customer_enrollment(expired,oa,iss,'person-E') IS NOT NULL
 OR control.approve_customer_enrollment(expired,oa,actor)
 THEN RAISE EXCEPTION 'Expired approval was revived'; END IF;
 RESET ROLE;
 IF (SELECT count(*) FROM control.identity_accounts WHERE organization_id IN (oa,ob,inactive))<>1
 THEN RAISE EXCEPTION 'Rejected staging left partial account'; END IF;
END
$test$;
ROLLBACK;
