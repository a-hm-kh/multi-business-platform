-- Rollback-only checks for cancellation before and after provider binding.
BEGIN;
CREATE ROLE platform_cancel_reservation_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_cancel_reservation_fixture;
GRANT EXECUTE ON FUNCTION control.cancel_provider_enrollment(uuid,uuid,text,text,text) TO platform_cancel_reservation_fixture;
DO $test$
DECLARE
 org uuid:=gen_random_uuid(); other_org uuid:=gen_random_uuid();
 actor uuid:=gen_random_uuid(); other_actor uuid:=gen_random_uuid();
 req uuid:=gen_random_uuid(); bound_req uuid:=gen_random_uuid(); staged_req uuid:=gen_random_uuid();
 expired uuid:=gen_random_uuid(); legacy uuid:=gen_random_uuid();
 nonce uuid; bound_nonce uuid; staged_nonce uuid; expired_nonce uuid:=gen_random_uuid();
 actor_session uuid; second_session uuid; v_bound_subject uuid:=gen_random_uuid(); staged_subject uuid:=gen_random_uuid();
 cancelled_time timestamptz; iss text:='https://cancel-reservation.invalid';
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(org,'Cancel fixture','restaurant','active','USD','UTC','en'),
       (other_org,'Other fixture','restaurant','active','USD','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(actor,org,true),(other_actor,org,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(actor,org,true),(other_actor,org,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(iss,'actor',actor,true),(iss,'other',other_actor,true);
 INSERT INTO control.enrollment_approver_grants(account_id,organization_id) VALUES(actor,org),(other_actor,org);
 actor_session:=control.issue_customer_session(iss,'actor','device',org, date_trunc('second',transaction_timestamp()));
 second_session:=control.issue_customer_session(iss,'other','device',org, date_trunc('second',transaction_timestamp()));
 IF actor_session IS NULL OR second_session IS NULL THEN RAISE EXCEPTION 'Missing fixture actor session'; END IF;
 nonce:=control.reserve_provider_enrollment(req,org,iss,'actor','device');
 bound_nonce:=control.reserve_provider_enrollment(bound_req,org,iss,'actor','device');
 staged_nonce:=control.reserve_provider_enrollment(staged_req,org,iss,'actor','device');
 IF nonce IS NULL OR bound_nonce IS NULL OR staged_nonce IS NULL
 OR NOT control.bind_provider_enrollment(bound_req,org,iss,'actor','device',bound_nonce,v_bound_subject)
 OR NOT control.bind_provider_enrollment(staged_req,org,iss,'actor','device',staged_nonce,staged_subject)
 OR control.stage_reserved_provider_enrollment(staged_req,org,iss,'actor','device',staged_nonce,staged_subject) IS NULL
 OR NOT control.approve_customer_enrollment(legacy,org,iss,'actor','device',iss,'legacy-subject')
 THEN RAISE EXCEPTION 'Cancellation fixture setup failed'; END IF;
 INSERT INTO control.provider_enrollment_reservations(request_id,organization_id,ownership_nonce,issuer,reserved_by,reserved_session_id,reserved_at,expires_at)
 VALUES(expired,org,expired_nonce,iss,actor,actor_session,clock_timestamp()-interval '2 days',clock_timestamp()-interval '1 day');
 IF has_function_privilege('platform_runtime','control.cancel_provider_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_enrollment_writer','control.cancel_provider_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_session_writer','control.cancel_provider_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_cancel_reservation_fixture','control.reserve_provider_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_cancel_reservation_fixture','control.bind_provider_enrollment(uuid,uuid,text,text,text,uuid,uuid)','EXECUTE')
 OR has_table_privilege('platform_cancel_reservation_fixture','control.provider_enrollment_reservations','UPDATE')
 OR has_table_privilege('platform_cancel_reservation_fixture','control.provider_enrollment_reservations','SELECT')
 THEN RAISE EXCEPTION 'Cancellation privilege boundary failed'; END IF;
 SET LOCAL ROLE platform_cancel_reservation_fixture;
 IF control.cancel_provider_enrollment(req,other_org,iss,'actor','device') IS NOT NULL
 OR control.cancel_provider_enrollment(req,org,iss,'actor','wrong-device') IS NOT NULL
 OR control.cancel_provider_enrollment(gen_random_uuid(),org,iss,'actor','device') IS NOT NULL
 OR control.cancel_provider_enrollment(staged_req,org,iss,'actor','device') IS NOT NULL
 OR control.cancel_provider_enrollment(legacy,org,iss,'actor','device') IS NOT NULL
 THEN RAISE EXCEPTION 'Invalid cancellation accepted'; END IF;
 IF control.cancel_provider_enrollment(req,org,iss,'other','device') IS DISTINCT FROM nonce
 OR control.cancel_provider_enrollment(expired,org,iss,'actor','device') IS DISTINCT FROM expired_nonce
 THEN RAISE EXCEPTION 'Unbound or expired cancellation failed'; END IF;
 RESET ROLE;
 SELECT cancelled_at INTO cancelled_time FROM control.provider_enrollment_reservations WHERE request_id=req;
 SET LOCAL ROLE platform_cancel_reservation_fixture;
 IF control.cancel_provider_enrollment(req,org,iss,'other','device') IS DISTINCT FROM nonce
 OR control.cancel_provider_enrollment(req,org,iss,'actor','device') IS NOT NULL
 THEN RAISE EXCEPTION 'Cancellation retry actor mismatch'; END IF;
 RESET ROLE;
 IF control.reserve_provider_enrollment(req,org,iss,'actor','device') IS NOT NULL
 OR control.bind_provider_enrollment(req,org,iss,'actor','device',nonce,gen_random_uuid())
 OR control.approve_customer_enrollment(req,org,iss,'actor','device',iss,'bypass')
 OR EXISTS(SELECT 1 FROM control.approved_enrollments WHERE request_id IN (req,expired))
 OR NOT EXISTS(SELECT 1 FROM control.provider_enrollment_reservations WHERE request_id=req
  AND cancelled_at=cancelled_time AND cancelled_by=other_actor AND cancelled_session_id=second_session AND provider_subject IS NULL)
 THEN RAISE EXCEPTION 'Cancelled intent revived or audit changed'; END IF;
 -- Legacy approval-cancellation capability must synchronize the reservation too.
 IF NOT control.cancel_customer_enrollment(bound_req,org,iss,'actor','device')
 OR NOT control.cancel_customer_enrollment(legacy,org,iss,'actor','device')
 THEN RAISE EXCEPTION 'Bound or legacy cancellation failed'; END IF;
 SET LOCAL ROLE platform_cancel_reservation_fixture;
 IF control.cancel_provider_enrollment(bound_req,org,iss,'actor','device') IS DISTINCT FROM bound_nonce
 THEN RAISE EXCEPTION 'Bound cancellation retry failed'; END IF;
 RESET ROLE;
 IF control.stage_customer_enrollment(bound_req,org,iss,v_bound_subject::text) IS NOT NULL
 OR control.bind_provider_enrollment(bound_req,org,iss,'actor','device',bound_nonce,v_bound_subject)
 OR control.reserve_provider_enrollment(bound_req,org,iss,'actor','device') IS NOT NULL
 OR NOT EXISTS(SELECT 1 FROM control.provider_enrollment_reservations r JOIN control.approved_enrollments a ON a.request_id=r.approval_request_id
  WHERE r.request_id=bound_req AND r.cancelled_at IS NOT NULL AND r.cancelled_at=a.cancelled_at
  AND r.cancelled_by=a.cancelled_by AND r.cancelled_session_id=a.cancelled_session_id
  AND r.provider_subject=v_bound_subject AND a.staged_at IS NULL)
 OR EXISTS(SELECT 1 FROM control.provider_enrollment_reservations WHERE request_id=staged_req AND cancelled_at IS NOT NULL)
 THEN RAISE EXCEPTION 'Bound cancellation audit or stage boundary failed'; END IF;
 UPDATE control.identity_accounts SET is_active=false WHERE id=other_actor;
 UPDATE control.identity_accounts SET is_active=true WHERE id=other_actor;
 SET LOCAL ROLE platform_cancel_reservation_fixture;
 IF control.cancel_provider_enrollment(req,org,iss,'other','device') IS NOT NULL
 THEN RAISE EXCEPTION 'Revoked session accepted on cancellation retry'; END IF;
 RESET ROLE;
END
$test$;
ROLLBACK;
