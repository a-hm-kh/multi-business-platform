BEGIN;
CREATE ROLE platform_contact_proof_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_contact_proof_fixture;
GRANT EXECUTE ON FUNCTION control.issue_initial_contact_challenge(uuid,text,text,text,timestamptz,boolean,bytea),
 control.ack_initial_contact_delivery(uuid,text,text,text,timestamptz,boolean,bytea),
 control.confirm_initial_contact_challenge(uuid,text,text,text,timestamptz,boolean,bytea) TO platform_contact_proof_fixture;
DO $test$
DECLARE business text:='https://contact.invalid/realms/business'; admin text:='https://contact.invalid/realms/platform-admin';
 org uuid:=gen_random_uuid(); org2 uuid:=gen_random_uuid(); a uuid:=gen_random_uuid(); b uuid:=gen_random_uuid();
 ca uuid:=gen_random_uuid(); cb uuid:=gen_random_uuid(); cc uuid:=gen_random_uuid(); auth timestamptz:=date_trunc('second',clock_timestamp())-interval '2 seconds';
 digest bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8')); wrong bytea:=sha256(convert_to(gen_random_uuid()::text,'UTF8'));
BEGIN
 INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(org,'Contact fixture A','restaurant','active','EUR','UTC','en'),(org2,'Contact fixture B','restaurant','active','EUR','UTC','en');
 INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(a,org,true),(b,org2,true);
 INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(a,org,true),(b,org2,true);
 INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(business,'subject-a',a,true),(business,'subject-b',b,true);
 INSERT INTO control.platform_administrator_grants(issuer,subject,is_active) VALUES(admin,'subject-a',true);
 IF control.issue_customer_session(business,'subject-a','device',org,auth) IS NULL
 OR control.issue_customer_session(business,'subject-a','peer',org,auth) IS NULL
 OR control.issue_customer_session(business,'subject-b','device',org2,auth) IS NULL
 OR control.issue_platform_administrator_session(admin,'subject-a','device',auth) IS NULL
 THEN RAISE EXCEPTION 'Contact proof session setup failed'; END IF;
 INSERT INTO control.initial_security_contact_candidates(id,issuer,subject,email,approval_evidence)
 VALUES(ca,business,'subject-a','a@example.invalid',gen_random_uuid()),(cb,business,'subject-b','b@example.invalid',gen_random_uuid()),
 (cc,admin,'subject-a','admin@example.invalid',gen_random_uuid());
 IF has_table_privilege('platform_contact_proof_fixture','control.initial_security_contact_candidates','INSERT')
 OR has_table_privilege('platform_contact_proof_fixture','control.initial_security_contact_challenges','SELECT')
 OR has_function_privilege('platform_contact_proof_fixture','control.record_initial_verified_security_contact(text,text,text,uuid)','EXECUTE')
 OR has_function_privilege('platform_runtime','control.issue_initial_contact_challenge(uuid,text,text,text,timestamptz,boolean,bytea)','EXECUTE')
 THEN RAISE EXCEPTION 'Contact proof capability not isolated'; END IF;
 SET LOCAL ROLE platform_contact_proof_fixture;
 IF control.issue_initial_contact_challenge(cb,business,'subject-a','device',auth,false,digest) IS NOT NULL
 OR control.issue_initial_contact_challenge(cc,admin,'subject-a','device',auth,false,digest) IS NOT NULL
 OR control.issue_initial_contact_challenge(ca,business,'subject-a','device',auth-interval '1 second',false,digest) IS NOT NULL
 OR control.issue_initial_contact_challenge(ca,business,'subject-a','device',auth,false,digest) IS DISTINCT FROM 'a@example.invalid'
 THEN RAISE EXCEPTION 'Initial proof issuance scope or MFA failed'; END IF;
 IF control.issue_initial_contact_challenge(ca,business,'subject-a','peer',auth,false,wrong) IS NOT NULL
 OR control.confirm_initial_contact_challenge(ca,business,'subject-a','device',auth,false,digest)
 OR control.ack_initial_contact_delivery(ca,business,'subject-a','peer',auth,false,digest)
 OR NOT control.ack_initial_contact_delivery(ca,business,'subject-a','device',auth,false,digest)
 THEN RAISE EXCEPTION 'Contact delivery, replay or session binding failed'; END IF;
 IF control.confirm_initial_contact_challenge(ca,business,'subject-a','peer',auth,false,digest)
 OR control.confirm_initial_contact_challenge(ca,business,'subject-a','device',auth,false,wrong)
 OR control.confirm_initial_contact_challenge(ca,business,'subject-b','device',auth,false,digest)
 OR NOT control.confirm_initial_contact_challenge(ca,business,'subject-a','device',auth,false,digest)
 THEN RAISE EXCEPTION 'Contact confirmation scope or digest failed'; END IF;
 IF control.confirm_initial_contact_challenge(ca,business,'subject-a','device',auth,false,digest)
 OR control.issue_initial_contact_challenge(ca,business,'subject-a','device',auth,false,digest) IS NOT NULL
 THEN RAISE EXCEPTION 'Confirmed contact replay accepted'; END IF;
 IF control.issue_initial_contact_challenge(cc,admin,'subject-a','device',auth,true,digest) IS DISTINCT FROM 'admin@example.invalid'
 THEN RAISE EXCEPTION 'Administrator contact issue failed'; END IF;
 IF NOT control.ack_initial_contact_delivery(cc,admin,'subject-a','device',auth,true,digest)
 OR control.confirm_initial_contact_challenge(cc,admin,'subject-a','device',auth,false,digest)
 THEN RAISE EXCEPTION 'Administrator MFA confirmation failed'; END IF;
 RESET ROLE;
 UPDATE control.platform_administrator_sessions s SET revoked_at=clock_timestamp()
 FROM control.platform_administrator_grants g WHERE s.grant_id=g.id AND g.issuer=admin AND g.subject='subject-a';
 SET LOCAL ROLE platform_contact_proof_fixture;
 IF control.confirm_initial_contact_challenge(cc,admin,'subject-a','device',auth,true,digest)
 THEN RAISE EXCEPTION 'Revoked administrator contact confirmation accepted'; END IF;
 IF control.issue_initial_contact_challenge(cb,business,'subject-b','device',auth,false,digest) IS DISTINCT FROM 'b@example.invalid'
 THEN RAISE EXCEPTION 'Second account contact issue failed'; END IF;
 RESET ROLE;
 -- Simulated elapsed challenge in disposable rollback transaction only.
 UPDATE control.initial_security_contact_challenges SET issued_at=issued_at-interval '10 minutes',
 expires_at=expires_at-interval '10 minutes' WHERE candidate_id=cb;
 SET LOCAL ROLE platform_contact_proof_fixture;
 IF control.ack_initial_contact_delivery(cb,business,'subject-b','device',auth,false,digest)
 OR control.confirm_initial_contact_challenge(cb,business,'subject-b','device',auth,false,digest)
 THEN RAISE EXCEPTION 'Expired contact proof accepted'; END IF;
 RESET ROLE;
 IF (SELECT count(*) FROM control.identity_security_contacts WHERE issuer=business OR issuer=admin)<>1
 OR NOT EXISTS(SELECT 1 FROM control.identity_security_contacts WHERE issuer=business AND subject='subject-a'
 AND email='a@example.invalid' AND verification_evidence=ca)
 OR NOT EXISTS(SELECT 1 FROM control.initial_security_contact_challenges WHERE candidate_id=ca AND confirmed_at IS NOT NULL)
 THEN RAISE EXCEPTION 'Durable exact contact proof missing'; END IF;
END
$test$;
ROLLBACK;
