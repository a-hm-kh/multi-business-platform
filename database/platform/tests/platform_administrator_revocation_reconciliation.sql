BEGIN;
CREATE ROLE platform_admin_reconciliation_fixture NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA control TO platform_admin_reconciliation_fixture;
GRANT EXECUTE ON FUNCTION control.resolve_pending_administrator_revocation(uuid),control.claim_administrator_revocation(text),
 control.observe_administrator_provider_absence(uuid,uuid,text,text,text) TO platform_admin_reconciliation_fixture;
DO $test$
DECLARE iss text:='http://127.0.0.1:5081/realms/platform-admin'; auth timestamptz:=date_trunc('second',clock_timestamp())-interval '1 hour';
 actor uuid; device uuid; other uuid; upstream uuid; claimed record;
BEGIN
 INSERT INTO control.platform_administrator_grants(issuer,subject,is_active) VALUES(iss,'allowed',true),(iss,'other',true);
 actor:=control.issue_platform_administrator_session(iss,'allowed','actor',auth);
 device:=control.issue_platform_administrator_session(iss,'allowed','device',auth);
 upstream:=control.issue_platform_administrator_session(iss,'allowed','upstream',auth);
 other:=control.issue_platform_administrator_session(iss,'other','device',auth);
 IF actor IS NULL OR device IS NULL OR upstream IS NULL OR other IS NULL THEN RAISE EXCEPTION 'Session setup failed'; END IF;
 IF control.revoke_own_platform_administrator_session(iss,'allowed','actor',auth,device) IS DISTINCT FROM device
 THEN RAISE EXCEPTION 'Local revocation failed'; END IF;
 SET LOCAL ROLE platform_admin_reconciliation_fixture;
 IF NOT EXISTS(SELECT 1 FROM control.resolve_pending_administrator_revocation(device) r
 WHERE r.issuer=iss AND r.subject='allowed' AND r.provider_session_id='device')
 OR EXISTS(SELECT 1 FROM control.resolve_pending_administrator_revocation(actor))
 OR EXISTS(SELECT 1 FROM control.resolve_pending_administrator_revocation(other))
 OR has_function_privilege('platform_admin_reconciliation_fixture','control.apply_platform_administrator_logout(text,text,text,text)','EXECUTE')
 OR has_table_privilege('platform_admin_reconciliation_fixture','control.platform_administrator_revocation_reconciliation','UPDATE')
 THEN RAISE EXCEPTION 'Pending capability not isolated'; END IF;
 RESET ROLE;
 IF NOT control.apply_platform_administrator_logout(iss,'allowed','unrelated','wrong-target')
 THEN RAISE EXCEPTION 'Unrelated receipt failed'; END IF;
 IF NOT EXISTS(SELECT 1 FROM control.resolve_pending_administrator_revocation(device))
 THEN RAISE EXCEPTION 'Unrelated receipt closed pending obligation'; END IF;
 IF NOT control.apply_platform_administrator_logout(iss,'allowed','device','exact-target')
 OR NOT control.apply_platform_administrator_logout(iss,'allowed','upstream','upstream-first')
 THEN RAISE EXCEPTION 'Signed receipt application failed'; END IF;
 IF EXISTS(SELECT 1 FROM control.resolve_pending_administrator_revocation(device))
 OR EXISTS(SELECT 1 FROM control.resolve_pending_administrator_revocation(upstream))
 OR (SELECT count(*) FROM control.platform_administrator_revocation_reconciliation WHERE observation_event_id IN ('exact-target','upstream-first'))<>2
 OR control.resolve_platform_administrator_session(iss,'allowed','actor',auth) IS DISTINCT FROM actor
 OR control.resolve_platform_administrator_session(iss,'other','device',auth) IS DISTINCT FROM other
 THEN RAISE EXCEPTION 'Exact receipt reconciliation failed'; END IF;
 IF NOT control.apply_platform_administrator_logout(iss,'allowed','device','exact-target')
 OR NOT control.apply_platform_administrator_logout(iss,'allowed','device','second-target')
 THEN RAISE EXCEPTION 'Receipt retry failed'; END IF;
 IF (SELECT observation_event_id FROM control.platform_administrator_revocation_reconciliation WHERE session_id=device)<>'exact-target'
 THEN RAISE EXCEPTION 'Original observation overwritten'; END IF;
 IF control.revoke_platform_administrator_session(iss,'allowed','actor',auth) IS DISTINCT FROM actor
 THEN RAISE EXCEPTION 'Self revocation failed'; END IF;
 IF NOT EXISTS(SELECT 1 FROM control.resolve_pending_administrator_revocation(actor))
 THEN RAISE EXCEPTION 'Self revocation obligation missing'; END IF;
 SET LOCAL ROLE platform_admin_reconciliation_fixture;
 IF EXISTS(SELECT 1 FROM control.claim_administrator_revocation(replace(iss,'platform-admin','business')))
 THEN RAISE EXCEPTION 'Wrong realm claim accepted'; END IF;
 SELECT * INTO claimed FROM control.claim_administrator_revocation(iss);
 IF claimed.session_id IS DISTINCT FROM actor OR claimed.subject IS DISTINCT FROM 'allowed' OR claimed.provider_session_id IS DISTINCT FROM 'actor'
 OR EXISTS(SELECT 1 FROM control.claim_administrator_revocation(iss))
 OR control.observe_administrator_provider_absence(actor,gen_random_uuid(),iss,'allowed','actor')
 OR control.observe_administrator_provider_absence(actor,claimed.lease_id,iss,'other','actor')
 OR NOT control.observe_administrator_provider_absence(actor,claimed.lease_id,iss,'allowed','actor')
 OR EXISTS(SELECT 1 FROM control.claim_administrator_revocation(iss))
 THEN RAISE EXCEPTION 'Exact administrative worker lease failed'; END IF;
 RESET ROLE;
 IF NOT EXISTS(SELECT 1 FROM control.platform_administrator_revocation_reconciliation WHERE session_id=actor
 AND provider_absence_observed_at IS NOT NULL AND observed_at IS NULL AND observation_event_id IS NULL AND attempts=1)
 THEN RAISE EXCEPTION 'Absence evidence confused with signed receipt'; END IF;
 IF NOT control.apply_platform_administrator_logout(iss,'allowed','actor','late-actor-receipt')
 THEN RAISE EXCEPTION 'Late callback rejected'; END IF;
 -- A separate SQL statement observes the state committed by the volatile
 -- callback rather than relying on expression evaluation order/snapshot.
 IF NOT EXISTS(SELECT 1 FROM control.platform_administrator_revocation_reconciliation WHERE session_id=actor
 AND provider_absence_observed_at IS NOT NULL AND observation_event_id='late-actor-receipt')
 THEN RAISE EXCEPTION 'Late callback evidence missing'; END IF;
 UPDATE control.platform_administrator_grants SET is_active=false WHERE issuer=iss AND subject='other';
 IF NOT EXISTS(SELECT 1 FROM control.resolve_pending_administrator_revocation(other))
 THEN RAISE EXCEPTION 'Grant disable obligation missing'; END IF;
END
$test$;
ROLLBACK;
