BEGIN;
CREATE ROLE platform_admin_management_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_admin_management_fixture;
GRANT EXECUTE ON FUNCTION control.list_own_platform_administrator_sessions(text,text,text,timestamptz),
 control.revoke_own_platform_administrator_session(text,text,text,timestamptz,uuid) TO platform_admin_management_fixture;
DO $test$
DECLARE iss text:='http://127.0.0.1:5081/realms/platform-admin'; auth timestamptz:=date_trunc('second',clock_timestamp())-interval '1 hour';
 actor uuid; device uuid; other uuid; items jsonb;
BEGIN
 INSERT INTO control.platform_administrator_grants(issuer,subject,is_active) VALUES(iss,'allowed',true),(iss,'other',true);
 actor:=control.issue_platform_administrator_session(iss,'allowed','actor',auth);
 device:=control.issue_platform_administrator_session(iss,'allowed','device',auth);
 other:=control.issue_platform_administrator_session(iss,'other','device',auth);
 IF actor IS NULL OR device IS NULL OR other IS NULL THEN RAISE EXCEPTION 'Session setup failed'; END IF;
 IF has_function_privilege('platform_runtime','control.list_own_platform_administrator_sessions(text,text,text,timestamptz)','EXECUTE')
 OR has_function_privilege('platform_admin_management_fixture','control.issue_platform_administrator_session(text,text,text,timestamptz)','EXECUTE')
 OR has_function_privilege('platform_admin_management_fixture','control.apply_platform_administrator_logout(text,text,text,text)','EXECUTE')
 OR has_table_privilege('platform_admin_management_fixture','control.platform_administrator_grants','UPDATE')
 OR has_table_privilege('platform_admin_management_fixture','control.platform_administrator_session_management_audit','INSERT')
 THEN RAISE EXCEPTION 'Management capability not isolated'; END IF;
 SET LOCAL ROLE platform_admin_management_fixture;
 items:=control.list_own_platform_administrator_sessions(iss,'allowed','actor',auth)::jsonb;
 IF items IS NULL OR jsonb_array_length(items)<>2
 OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(items) i WHERE i->>'id'=actor::text AND i->>'current'='true')
 OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(items) i WHERE i->>'id'=device::text AND i->>'current'='false')
 OR EXISTS(SELECT 1 FROM jsonb_array_elements(items) i WHERE i->>'id'=other::text OR i ? 'providerSessionId' OR i ? 'subject')
 THEN RAISE EXCEPTION 'Session list scope or shape wrong'; END IF;
 IF control.list_own_platform_administrator_sessions(iss,'allowed','actor',auth+interval '1 second') IS NOT NULL
 OR control.revoke_own_platform_administrator_session(iss,'allowed','actor',auth,other) IS NOT NULL
 OR control.revoke_own_platform_administrator_session(iss,'allowed','actor',auth+interval '1 second',device) IS NOT NULL
 OR control.revoke_own_platform_administrator_session(iss,'allowed','unknown',auth,device) IS NOT NULL
 THEN RAISE EXCEPTION 'Invalid management request accepted'; END IF;
 IF control.revoke_own_platform_administrator_session(iss,'allowed','actor',auth,device) IS DISTINCT FROM device
 THEN RAISE EXCEPTION 'Own device revocation failed'; END IF;
 IF control.revoke_own_platform_administrator_session(iss,'allowed','actor',auth,device) IS NOT NULL
 OR jsonb_array_length(control.list_own_platform_administrator_sessions(iss,'allowed','actor',auth)::jsonb)<>1
 THEN RAISE EXCEPTION 'Revoked session remained visible or replay accepted'; END IF;
 IF control.revoke_own_platform_administrator_session(iss,'allowed','actor',auth,actor) IS DISTINCT FROM actor
 THEN RAISE EXCEPTION 'Own current device revocation failed'; END IF;
 IF control.list_own_platform_administrator_sessions(iss,'allowed','actor',auth) IS NOT NULL
 OR control.revoke_own_platform_administrator_session(iss,'allowed','actor',auth,other) IS NOT NULL
 THEN RAISE EXCEPTION 'Revoked actor retained management access'; END IF;
 RESET ROLE;
 IF control.resolve_platform_administrator_session(iss,'other','device',auth) IS DISTINCT FROM other
 OR control.issue_platform_administrator_session(iss,'allowed','device',auth) IS NOT NULL
 OR (SELECT count(*) FROM control.platform_administrator_session_management_audit WHERE actor_session_id=actor)<>2
 OR (SELECT count(*) FROM control.platform_administrator_session_audit WHERE event_type='revoked')<>2
 THEN RAISE EXCEPTION 'Management audit or isolation failed'; END IF;
END
$test$;
ROLLBACK;
