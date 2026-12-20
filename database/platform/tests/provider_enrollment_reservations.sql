-- Rollback-only PostgreSQL checks for durable reservation and exact binding.
BEGIN;
CREATE ROLE platform_reservation_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_reservation_fixture;
GRANT EXECUTE ON FUNCTION control.reserve_provider_enrollment(uuid,uuid,text,text,text),
 control.bind_provider_enrollment(uuid,uuid,text,text,text,uuid,uuid) TO platform_reservation_fixture;
DO $test$
DECLARE
 org uuid:=gen_random_uuid(); foreign_org uuid:=gen_random_uuid();
 actor uuid:=gen_random_uuid(); other_actor uuid:=gen_random_uuid(); foreign_actor uuid:=gen_random_uuid();
 req uuid:=gen_random_uuid(); competing uuid:=gen_random_uuid(); legacy uuid:=gen_random_uuid();
 expired uuid:=gen_random_uuid(); cancel_req uuid:=gen_random_uuid(); unbound uuid:=gen_random_uuid();
 nonce uuid; nonce2 uuid; cancel_nonce uuid; unbound_nonce uuid;
 provider_id uuid:=gen_random_uuid(); cancel_subject uuid:=gen_random_uuid(); existing_subject uuid:=gen_random_uuid();
 actor_session uuid; original_time timestamptz; original_expiry timestamptz; bound_time timestamptz;
 iss text:='https://reservation.invalid';
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(org,'Reservation fixture','restaurant','active','USD','UTC','en'),
       (foreign_org,'Other fixture','restaurant','active','USD','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(actor,org,true),(other_actor,org,true),(foreign_actor,foreign_org,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(actor,org,true),(other_actor,org,true),(foreign_actor,foreign_org,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(iss,'actor',actor,true),(iss,existing_subject::text,other_actor,true),(iss,'foreign-actor',foreign_actor,true);
 INSERT INTO control.enrollment_approver_grants(account_id,organization_id) VALUES(actor,org),(foreign_actor,foreign_org);
 actor_session:=control.issue_customer_session(iss,'actor','device',org, date_trunc('second',transaction_timestamp()));
 IF actor_session IS NULL OR control.issue_customer_session(iss,existing_subject::text,'device',org, date_trunc('second',transaction_timestamp())) IS NULL
 OR control.issue_customer_session(iss,'foreign-actor','device',foreign_org, date_trunc('second',transaction_timestamp())) IS NULL THEN RAISE EXCEPTION 'Reservation actor fixture failed'; END IF;
 IF NOT control.approve_customer_enrollment(legacy,org,iss,'actor','device',iss,'legacy-subject') THEN RAISE EXCEPTION 'Existing approval fixture failed'; END IF;
 IF has_function_privilege('platform_runtime','control.reserve_provider_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_enrollment_writer','control.bind_provider_enrollment(uuid,uuid,text,text,text,uuid,uuid)','EXECUTE')
 OR has_function_privilege('platform_session_writer','control.reserve_provider_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_reservation_fixture','control.stage_customer_enrollment(uuid,uuid,text,text)','EXECUTE')
 OR has_function_privilege('platform_reservation_fixture','control.approve_customer_enrollment(uuid,uuid,text,text,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_reservation_fixture','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE')
 OR has_table_privilege('platform_reservation_fixture','control.provider_enrollment_reservations','UPDATE')
 OR has_table_privilege('platform_reservation_fixture','control.provider_enrollment_reservations','SELECT')
 OR has_table_privilege('platform_reservation_fixture','control.approved_enrollments','INSERT')
 THEN RAISE EXCEPTION 'Reservation privileges not isolated'; END IF;
 SET LOCAL ROLE platform_reservation_fixture;
 IF control.reserve_provider_enrollment(req,org,iss,existing_subject::text,'device') IS NOT NULL
 OR control.reserve_provider_enrollment(req,org,iss,'actor','unknown') IS NOT NULL
 OR control.reserve_provider_enrollment(req,foreign_org,iss,'actor','device') IS NOT NULL
 OR control.reserve_provider_enrollment(legacy,org,iss,'actor','device') IS NOT NULL
 OR control.bind_provider_enrollment(req,org,iss,'actor','device',gen_random_uuid(),provider_id)
 THEN RAISE EXCEPTION 'Invalid reservation accepted'; END IF;
 nonce:=control.reserve_provider_enrollment(req,org,iss,'actor','device');
 nonce2:=control.reserve_provider_enrollment(competing,org,iss,'actor','device');
 cancel_nonce:=control.reserve_provider_enrollment(cancel_req,org,iss,'actor','device');
 unbound_nonce:=control.reserve_provider_enrollment(unbound,org,iss,'actor','device');
 IF nonce IS NULL OR nonce2 IS NULL OR cancel_nonce IS NULL OR unbound_nonce IS NULL OR nonce=nonce2
 OR control.reserve_provider_enrollment(req,org,iss,'actor','device') IS DISTINCT FROM nonce
 OR control.reserve_provider_enrollment(req,foreign_org,iss,'foreign-actor','device') IS NOT NULL
 THEN RAISE EXCEPTION 'Reservation retry or scope failed'; END IF;
 RESET ROLE;
 SELECT reserved_at,expires_at INTO original_time,original_expiry FROM control.provider_enrollment_reservations WHERE request_id=req;
 IF EXISTS (SELECT 1 FROM control.approved_enrollments WHERE request_id=req)
 OR control.approve_customer_enrollment(req,org,iss,'actor','device',iss,provider_id::text)
 THEN RAISE EXCEPTION 'Reservation bypassed provider binding'; END IF;
 INSERT INTO control.provider_enrollment_reservations(request_id,organization_id,ownership_nonce,issuer,reserved_by,reserved_session_id,reserved_at,expires_at)
 VALUES(expired,org,gen_random_uuid(),iss,actor,actor_session,clock_timestamp()-interval '2 days',clock_timestamp()-interval '1 day');
 SET LOCAL ROLE platform_reservation_fixture;
 IF control.reserve_provider_enrollment(expired,org,iss,'actor','device') IS NOT NULL
 OR control.bind_provider_enrollment(req,org,iss,'actor','device',nonce2,provider_id)
 OR control.bind_provider_enrollment(req,org,iss,'actor','device',nonce,existing_subject)
 OR control.bind_provider_enrollment(req,foreign_org,iss,'foreign-actor','device',nonce,provider_id)
 OR control.bind_provider_enrollment(req,org,iss,existing_subject::text,'device',nonce,provider_id)
 THEN RAISE EXCEPTION 'Invalid binding accepted'; END IF;
 RESET ROLE;
 DELETE FROM control.enrollment_approver_grants WHERE account_id=actor AND organization_id=org;
 SET LOCAL ROLE platform_reservation_fixture;
 IF control.reserve_provider_enrollment(req,org,iss,'actor','device') IS NOT NULL
 OR control.bind_provider_enrollment(req,org,iss,'actor','device',nonce,provider_id)
 THEN RAISE EXCEPTION 'Revoked grant accepted'; END IF;
 RESET ROLE;
 INSERT INTO control.enrollment_approver_grants(account_id,organization_id) VALUES(actor,org);
 SET LOCAL ROLE platform_reservation_fixture;
 IF NOT control.bind_provider_enrollment(req,org,iss,'actor','device',nonce,provider_id)
 OR NOT control.bind_provider_enrollment(cancel_req,org,iss,'actor','device',cancel_nonce,cancel_subject)
 THEN RAISE EXCEPTION 'Binding failed'; END IF;
 RESET ROLE;
 SELECT bound_at INTO bound_time FROM control.provider_enrollment_reservations WHERE request_id=req;
 SET LOCAL ROLE platform_reservation_fixture;
 IF NOT control.bind_provider_enrollment(req,org,iss,'actor','device',nonce,provider_id)
 OR control.bind_provider_enrollment(req,org,iss,'actor','device',nonce,gen_random_uuid())
 OR control.bind_provider_enrollment(competing,org,iss,'actor','device',nonce2,provider_id)
 THEN RAISE EXCEPTION 'Binding exact retry or subject conflict failed'; END IF;
 RESET ROLE;
 IF control.approve_customer_enrollment(gen_random_uuid(),org,iss,'actor','device',iss,provider_id::text)
 OR NOT control.cancel_customer_enrollment(cancel_req,org,iss,'actor','device') THEN RAISE EXCEPTION 'Bound subject reuse or cancellation failed'; END IF;
 SET LOCAL ROLE platform_reservation_fixture;
 IF control.reserve_provider_enrollment(cancel_req,org,iss,'actor','device') IS NOT NULL
 OR control.bind_provider_enrollment(cancel_req,org,iss,'actor','device',cancel_nonce,cancel_subject)
 THEN RAISE EXCEPTION 'Cancelled binding revived'; END IF;
 RESET ROLE;
 IF NOT EXISTS (SELECT 1 FROM control.provider_enrollment_reservations r JOIN control.approved_enrollments a ON a.request_id=r.approval_request_id
 WHERE r.request_id=req AND r.organization_id=org AND r.ownership_nonce=nonce AND r.reserved_by=actor
 AND r.reserved_session_id=actor_session AND r.bound_session_id=actor_session AND r.provider_subject=provider_id
 AND r.reserved_at=original_time AND r.expires_at=original_expiry AND r.bound_at=bound_time
 AND a.target_issuer=iss AND a.target_subject=provider_id::text AND a.approved_by=actor
 AND a.approved_session_id=actor_session AND a.expires_at=original_expiry AND a.staged_at IS NULL)
 OR EXISTS (SELECT 1 FROM control.approved_enrollments WHERE request_id IN (competing,expired,unbound))
 OR EXISTS (SELECT 1 FROM control.provider_enrollment_reservations WHERE request_id=competing AND provider_subject IS NOT NULL)
 OR (SELECT count(*) FROM control.identity_accounts WHERE organization_id IN (org,foreign_org))<>3
 OR EXISTS (SELECT 1 FROM control.external_identities WHERE issuer=iss AND subject=provider_id::text)
 THEN RAISE EXCEPTION 'Reservation evidence or inactive boundary mismatch'; END IF;
 UPDATE control.identity_accounts SET is_active=false WHERE id=actor;
 UPDATE control.identity_accounts SET is_active=true WHERE id=actor;
 SET LOCAL ROLE platform_reservation_fixture;
 IF control.reserve_provider_enrollment(unbound,org,iss,'actor','device') IS NOT NULL
 OR control.bind_provider_enrollment(unbound,org,iss,'actor','device',unbound_nonce,gen_random_uuid())
 THEN RAISE EXCEPTION 'Revoked actor session reused'; END IF;
 RESET ROLE;
END
$test$;
ROLLBACK;
