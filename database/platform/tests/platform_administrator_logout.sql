BEGIN;
CREATE ROLE platform_admin_logout_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE platform_admin_issue_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_admin_logout_fixture,platform_admin_issue_fixture;
GRANT EXECUTE ON FUNCTION control.apply_platform_administrator_logout(text,text,text,text) TO platform_admin_logout_fixture;
GRANT EXECUTE ON FUNCTION control.issue_platform_administrator_session(text,text,text,timestamptz),
 control.resolve_platform_administrator_session(text,text,text,timestamptz) TO platform_admin_issue_fixture;
DO $test$
DECLARE iss text:='http://127.0.0.1:5081/realms/platform-admin';
 auth timestamptz:=date_trunc('second',clock_timestamp())-interval '1 hour';
 first_id uuid; second_id uuid; other_id uuid;
BEGIN
 IF has_function_privilege('platform_runtime','control.apply_platform_administrator_logout(text,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_session_writer','control.apply_platform_administrator_logout(text,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_admin_logout_fixture','control.issue_platform_administrator_session(text,text,text,timestamptz)','EXECUTE')
 OR has_function_privilege('platform_admin_logout_fixture','control.apply_provider_logout_event(text,text,text,text)','EXECUTE')
 OR has_function_privilege('platform_admin_issue_fixture','control.apply_platform_administrator_logout(text,text,text,text)','EXECUTE')
 OR has_table_privilege('platform_admin_logout_fixture','control.platform_administrator_logout_barriers','DELETE')
 THEN RAISE EXCEPTION 'Administrative logout capability not isolated'; END IF;
 -- Logout may precede the grant and the local session.
 SET LOCAL ROLE platform_admin_logout_fixture;
 IF control.apply_platform_administrator_logout(replace(iss,'platform-admin','business'),'allowed','before','bad')
 OR NOT control.apply_platform_administrator_logout(iss,'allowed','before','event-before')
 OR NOT control.apply_platform_administrator_logout(iss,'allowed','before','event-before')
 OR control.apply_platform_administrator_logout(iss,'allowed','unrelated','event-before')
 THEN RAISE EXCEPTION 'Administrative logout receipt validation/replay failed'; END IF;
 RESET ROLE;
 INSERT INTO control.platform_administrator_grants(issuer,subject,is_active) VALUES(iss,'allowed',true),(iss,'other',true);
 SET LOCAL ROLE platform_admin_issue_fixture;
 IF control.issue_platform_administrator_session(iss,'allowed','before',auth) IS NOT NULL
 THEN RAISE EXCEPTION 'Logout before issuance revived'; END IF;
 first_id:=control.issue_platform_administrator_session(iss,'allowed','sid',auth);
 second_id:=control.issue_platform_administrator_session(iss,'allowed','other-device',auth);
 other_id:=control.issue_platform_administrator_session(iss,'other','sid',auth);
 IF first_id IS NULL OR second_id IS NULL OR other_id IS NULL THEN RAISE EXCEPTION 'Admin session setup failed'; END IF;
 RESET ROLE;
 SET LOCAL ROLE platform_admin_logout_fixture;
 IF NOT control.apply_platform_administrator_logout(iss,'allowed','sid','event-after')
 OR NOT control.apply_platform_administrator_logout(iss,'allowed','sid','event-after')
 OR NOT control.apply_platform_administrator_logout(iss,'allowed','sid','event-distinct')
 OR control.apply_platform_administrator_logout(iss,'other','sid','event-after')
 THEN RAISE EXCEPTION 'Administrative logout replay/collision failed'; END IF;
 RESET ROLE;
 SET LOCAL ROLE platform_admin_issue_fixture;
 IF control.resolve_platform_administrator_session(iss,'allowed','sid',auth) IS NOT NULL
 OR control.issue_platform_administrator_session(iss,'allowed','sid',auth) IS NOT NULL
 OR control.resolve_platform_administrator_session(iss,'allowed','other-device',auth) IS DISTINCT FROM second_id
 OR control.resolve_platform_administrator_session(iss,'other','sid',auth) IS DISTINCT FROM other_id
 THEN RAISE EXCEPTION 'Administrative logout isolation/denial failed'; END IF;
 RESET ROLE;
 IF (SELECT count(*) FROM control.platform_administrator_logout_receipts)<>3
 OR (SELECT count(*) FROM control.platform_administrator_logout_barriers)<>2
 OR (SELECT count(*) FROM control.platform_administrator_session_audit WHERE event_type='revoked')<>1
 OR (SELECT count(*) FROM control.platform_administrator_sessions WHERE revoked_at IS NOT NULL)<>1
 OR (SELECT count(*) FROM control.provider_logout_receipts)<>0
 THEN RAISE EXCEPTION 'Administrative receipt/barrier/audit mismatch'; END IF;
END
$test$;
ROLLBACK;
