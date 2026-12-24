BEGIN;
CREATE ROLE platform_admin_session_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_admin_session_fixture;
GRANT EXECUTE ON FUNCTION control.issue_platform_administrator_session(text,text,text,timestamptz),
 control.resolve_platform_administrator_session(text,text,text,timestamptz),control.revoke_platform_administrator_session(text,text,text,timestamptz)
 TO platform_admin_session_fixture;
DO $test$
DECLARE iss text:='http://127.0.0.1:5081/realms/platform-admin'; auth timestamptz:=date_trunc('second',clock_timestamp())-interval '1 hour';
 first_id uuid; second_id uuid; other_id uuid; fresh_id uuid; barrier timestamptz; fresh_auth timestamptz;
BEGIN
 INSERT INTO control.platform_administrator_grants(issuer,subject,is_active) VALUES(iss,'allowed',true),(iss,'other',true),(iss,'inactive',false);
 IF has_function_privilege('platform_runtime','control.issue_platform_administrator_session(text,text,text,timestamptz)','EXECUTE')
 OR has_function_privilege('platform_session_writer','control.resolve_platform_administrator_session(text,text,text,timestamptz)','EXECUTE')
 OR has_table_privilege('platform_admin_session_fixture','control.platform_administrator_grants','UPDATE')
 OR has_table_privilege('platform_admin_session_fixture','control.platform_administrator_session_audit','INSERT')
 OR has_function_privilege('platform_admin_session_fixture','control.issue_customer_session(text,text,text,uuid,timestamptz)','EXECUTE')
 THEN RAISE EXCEPTION 'Administrative capability not isolated'; END IF;
 SET LOCAL ROLE platform_admin_session_fixture;
 IF control.issue_platform_administrator_session(iss,'ungranted','sid',auth) IS NOT NULL
 OR control.issue_platform_administrator_session(iss,'inactive','sid',auth) IS NOT NULL
 OR control.issue_platform_administrator_session(replace(iss,'platform-admin','business'),'allowed','sid',auth) IS NOT NULL
 OR control.issue_platform_administrator_session(iss,'allowed','sid',NULL) IS NOT NULL
 OR control.issue_platform_administrator_session(iss,'allowed','sid',clock_timestamp()-interval '12 hours') IS NOT NULL
 OR control.issue_platform_administrator_session(iss,'allowed','sid',clock_timestamp()+interval '1 second') IS NOT NULL
 OR control.resolve_platform_administrator_session(iss,'allowed','sid',auth) IS NOT NULL
 THEN RAISE EXCEPTION 'Invalid administrator issuance accepted'; END IF;
 first_id:=control.issue_platform_administrator_session(iss,'allowed','sid',auth);
 second_id:=control.issue_platform_administrator_session(iss,'allowed','second',auth);
 other_id:=control.issue_platform_administrator_session(iss,'other','sid',auth);
 IF first_id IS NULL OR second_id IS NULL OR other_id IS NULL OR first_id=second_id OR first_id=other_id
 OR control.issue_platform_administrator_session(iss,'allowed','sid',auth) IS DISTINCT FROM first_id
 OR control.issue_platform_administrator_session(iss,'allowed','sid',auth+interval '1 second') IS NOT NULL
 OR control.resolve_platform_administrator_session(iss,'allowed','sid',auth) IS DISTINCT FROM first_id
 OR control.resolve_platform_administrator_session(iss,'allowed','sid',auth-interval '1 second') IS NOT NULL
 OR control.revoke_platform_administrator_session(iss,'allowed','sid',auth+interval '1 second') IS NOT NULL
 THEN RAISE EXCEPTION 'Administrative session binding failed'; END IF;
 IF control.revoke_platform_administrator_session(iss,'allowed','sid',auth) IS DISTINCT FROM first_id
 OR control.resolve_platform_administrator_session(iss,'allowed','sid',auth) IS NOT NULL
 OR control.issue_platform_administrator_session(iss,'allowed','sid',auth) IS NOT NULL
 OR control.revoke_platform_administrator_session(iss,'allowed','sid',auth) IS NOT NULL
 THEN RAISE EXCEPTION 'Administrative revocation/replay failed'; END IF;
 RESET ROLE;
 IF NOT EXISTS(SELECT 1 FROM control.platform_administrator_sessions WHERE id=first_id AND authenticated_at=auth AND expires_at=auth+interval '12 hours')
 THEN RAISE EXCEPTION 'Administrative deadline wrong'; END IF;
 BEGIN
  UPDATE control.platform_administrator_sessions SET expires_at=expires_at+interval '1 second' WHERE id=second_id;
  RAISE EXCEPTION 'Administrative deadline extension accepted';
 EXCEPTION WHEN check_violation THEN NULL;
 END;
 UPDATE control.platform_administrator_grants SET is_active=false WHERE issuer=iss AND subject='allowed';
 UPDATE control.platform_administrator_grants SET is_active=true WHERE issuer=iss AND subject='allowed'
 RETURNING reauthenticate_after INTO barrier;
 IF barrier IS NULL OR barrier<=auth THEN RAISE EXCEPTION 'Missing reauthentication barrier'; END IF;
 BEGIN
  UPDATE control.platform_administrator_grants SET reauthenticate_after=NULL WHERE issuer=iss AND subject='allowed';
  RAISE EXCEPTION 'Grant barrier reset accepted';
 EXCEPTION WHEN check_violation THEN NULL;
 END;
 SET LOCAL ROLE platform_admin_session_fixture;
 IF control.resolve_platform_administrator_session(iss,'allowed','second',auth) IS NOT NULL
 OR control.issue_platform_administrator_session(iss,'allowed','second',auth) IS NOT NULL
 OR control.issue_platform_administrator_session(iss,'allowed','previously-unseen',auth) IS NOT NULL
 OR control.issue_platform_administrator_session(iss,'allowed','boundary',barrier) IS NOT NULL
 OR control.resolve_platform_administrator_session(iss,'other','sid',auth) IS DISTINCT FROM other_id
 THEN RAISE EXCEPTION 'Administrative suspension isolation failed'; END IF;
 -- Signed auth_time is second-resolution: do not accept the transition second.
 PERFORM pg_sleep(1.1);
 fresh_auth:=date_trunc('second',clock_timestamp());
 fresh_id:=control.issue_platform_administrator_session(iss,'allowed','fresh',fresh_auth);
 IF fresh_id IS NULL OR control.resolve_platform_administrator_session(iss,'allowed','fresh',fresh_auth) IS DISTINCT FROM fresh_id
 OR control.issue_platform_administrator_session(iss,'allowed','fresh',auth) IS NOT NULL
 THEN RAISE EXCEPTION 'Fresh authentication after reactivation not isolated'; END IF;
 RESET ROLE;
 IF (SELECT count(*) FROM control.platform_administrator_session_audit)<>6
 THEN RAISE EXCEPTION 'Administrative session audit mismatch'; END IF;
END
$test$;
ROLLBACK;
