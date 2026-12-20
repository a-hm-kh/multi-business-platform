"""Actual logical backup/restore test, callable only from the disposable live fixture.

This deliberately does not implement a production restore worker or authorization
to reopen a restored database. No raw tokens are copied to the restore test.
"""
import json

def quarantined_restore(run, sql, issuer, subject, sid, organization, session, auth):
    # All commands run inside the uniquely named disposable control Compose stack.
    # An unrelated device remains active to detect accidental broad revocation.
    other = sql("""SELECT control.issue_customer_session(
 :'issuer', :'subject', :'sid' || '-restore-other', :'org',to_timestamp(:'auth'::double precision))::text;""")
    if not other:
        raise RuntimeError('Restore fixture second session issuance failed')

    # Another independent account in the second organization, with two devices.
    # A third device of the original account exercises targeted admin revocation.
    admin_session = sql("""SELECT control.issue_customer_session(
 :'issuer', :'subject', :'sid' || '-restore-admin', :'org',to_timestamp(:'auth'::double precision))::text;""")
    suspended_account = sql("""BEGIN;
INSERT INTO control.identity_accounts(id,is_active)
VALUES (gen_random_uuid(),true) RETURNING id AS suspend_id \\gset
INSERT INTO control.organization_memberships(account_id,organization_id,is_active)
VALUES (:'suspend_id',:'other_org',true);
INSERT INTO control.external_identities(issuer,subject,account_id,is_active)
VALUES (:'issuer',:'subject' || '-restore-suspension',:'suspend_id',true);
SELECT :'suspend_id';
COMMIT;""")
    suspension_org = sql("SELECT :'other_org';")
    suspension_sessions = sql("""SELECT control.issue_customer_session(
 :'issuer', :'subject' || '-restore-suspension', :'sid' || '-suspend-' || n, :'other_org',to_timestamp(:'auth'::double precision))::text
FROM generate_series(1,2) n;""").splitlines()
    if not admin_session or not suspended_account or len(suspension_sessions) != 2 or not all(suspension_sessions):
        raise RuntimeError('Restore account denial fixture issuance failed')

    def restored(statement, *values):
        return run('exec', '-T', 'postgres', 'sh', '-ec',
                   'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 '
                   '-U platform_bootstrap -d security_restore_fixture -v ON_ERROR_STOP=1 -Atq "$@"',
                   'sh', '-v', 'issuer=' + issuer, '-v', 'subject=' + subject,
                   '-v', 'sid=' + sid, '-v', 'org=' + organization, '-v', 'session=' + session,
                   '-v', 'other=' + other, '-v', 'admin_session=' + admin_session,
                   '-v', 'suspended_account=' + suspended_account,
                   '-v', 'suspension_org=' + suspension_org, '-v', 'auth=' + str(auth), *values, input_text=statement)

    run('exec', '-T', 'postgres', 'sh', '-ec',
        'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 '
        '-U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
        input_text="""CREATE DATABASE security_restore_fixture TEMPLATE template0;
REVOKE ALL ON DATABASE security_restore_fixture FROM PUBLIC;
REVOKE CONNECT ON DATABASE security_restore_fixture FROM platform_runtime,platform_logout_runtime,platform_migrator;
""")
    # pg_dump/pg_restore use the actual schema, data and object ACLs, not an
    # approximate fixture reconstruction. Backup file is temporary and contains
    # synthetic records only. It never leaves the disposable container.
    run('exec', '-T', 'postgres', 'sh', '-ec', """
umask 077
export PGPASSWORD="$POSTGRES_PASSWORD"
dump=$(mktemp /tmp/security-restore.XXXXXX)
trap 'rm -f "$dump"' EXIT
pg_dump -h 127.0.0.1 -U platform_bootstrap -d platform_control -Fc -f "$dump"
pg_restore -h 127.0.0.1 -U platform_bootstrap -d security_restore_fixture --exit-on-error --single-transaction "$dump"
""")

    def assert_quarantine():
        permissions = restored("""SELECT
 has_database_privilege('platform_runtime',current_database(),'CONNECT'),
 has_database_privilege('platform_logout_runtime',current_database(),'CONNECT'),
 has_database_privilege('platform_migrator',current_database(),'CONNECT');""")
        if permissions != 'f|f|f':
            raise RuntimeError('Restore quarantine connection privilege failure')
        # Prove actual runtime login fails due to database permission, not a bad password.
        run('exec', '-T', 'postgres', 'sh', '-ec', """
export PGPASSWORD="$PLATFORM_RUNTIME_PASSWORD"
if output=$(psql -X -h 127.0.0.1 -U platform_runtime -d security_restore_fixture -Atc 'SELECT 1' 2>&1); then
    exit 1
fi
case "$output" in
    *"permission denied for database"*) exit 0 ;;
    *) exit 1 ;;
esac
""")

    assert_quarantine()
    before = restored("""SELECT
 (SELECT count(*) FROM control.customer_sessions WHERE id=:'session' AND revoked_at IS NULL),
 (SELECT count(*) FROM control.customer_sessions WHERE id=:'other' AND revoked_at IS NULL),
 (SELECT count(*) FROM control.provider_logout_receipts),
 (SELECT count(*) FROM control.provider_session_logout_barriers);""")
    if before != '1|1|0|0':
        raise RuntimeError('Unexpected pre-revocation snapshot state')
    print('PASS: actual logical backup restored in quarantine with stale active session; runtime connection denied', flush=True)

    def reconcile():
        # Trusted source is the still-live original database AFTER actual verified
        # callback commit. No token, user-supplied event, or fabricated receipt.
        raw = sql("""SELECT json_build_array(issuer,subject,provider_session_id,event_id)::text
FROM control.provider_logout_receipts
WHERE issuer=:'issuer' AND subject=:'subject' AND provider_session_id=:'sid';""")
        if not raw:
            assert_quarantine()
            raise RuntimeError('Missing authoritative committed restore receipt')
        event = json.loads(raw)
        if not isinstance(event, list) or len(event) != 4 or event[:3] != [issuer, subject, sid] or not isinstance(event[3], str) or not event[3]:
            raise RuntimeError('Missing authoritative committed restore receipt')
        # Replay using the existing narrow capability. SET ROLE is performed by
        # the disposable maintenance connection; runtime stays quarantined.
        replayed = restored("""SET ROLE platform_logout_runtime;
SELECT control.apply_provider_logout_event(:'issuer',:'subject',:'sid',:'jti');
SELECT control.apply_provider_logout_event(:'issuer',:'subject',:'sid',:'jti');
RESET ROLE;
SET ROLE platform_session_writer;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid',:'org',to_timestamp(:'auth'::double precision)) IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-restore-other',:'org',to_timestamp(:'auth'::double precision))=:'other'::uuid;
RESET ROLE;""", '-v', 'jti=' + event[3])
        if replayed.splitlines() != ['t', 't', 't', 't']:
            raise RuntimeError('Restore reconciliation or reissue isolation failed')
        after = restored("""SELECT
 (SELECT count(*) FROM control.customer_sessions WHERE id=:'session' AND revoked_at IS NOT NULL),
 (SELECT count(*) FROM control.customer_sessions WHERE id=:'other' AND revoked_at IS NULL),
 (SELECT count(*) FROM control.provider_logout_receipts),
 (SELECT count(*) FROM control.provider_session_logout_barriers),
 (SELECT count(*) FROM control.session_lifecycle_audit WHERE session_id=:'session' AND event_type='revoked');""")
        if after != '1|1|1|1|1':
            raise RuntimeError('Reconciled backup revocation, receipt or audit mismatch')
        assert_quarantine()
        print('PASS: actual stale backup reconciled from committed receipt; repeat replay and reissue denied, unrelated device active, quarantine preserved', flush=True)

    def reconcile_account_denials():
        # This is deliberately separate from the provider receipt test. Exercise
        # only authoritative state changes against the exact existing snapshot.
        changed = sql("""BEGIN;
SELECT control.revoke_customer_session(:'issuer',:'subject',:'sid' || '-restore-admin');
UPDATE control.identity_accounts SET is_active=false
WHERE id=(SELECT account_id FROM control.external_identities
          WHERE issuer=:'issuer' AND subject=:'subject' || '-restore-suspension');
SELECT count(*) FROM control.customer_sessions s
JOIN control.external_identities e ON e.account_id=s.account_id
WHERE e.issuer=:'issuer' AND e.subject=:'subject' || '-restore-suspension'
AND s.revoked_at IS NOT NULL;
COMMIT;""")
        if changed.splitlines() != ['t', '2']:
            raise RuntimeError('Authoritative admin revocation or suspension failed')
        # Export minimal state from the authoritative source. No token material.
        raw = sql("""SELECT json_build_object(
 'admin', (SELECT json_build_object('session',s.id,'account',s.account_id,'org',s.organization_id)
           FROM control.customer_sessions s JOIN control.customer_session_bindings b ON b.session_id=s.id
           WHERE b.issuer=:'issuer' AND b.subject=:'subject'
           AND b.provider_session_id=:'sid' || '-restore-admin' AND s.revoked_at IS NOT NULL),
 'suspension', (SELECT json_build_object('account',a.id,'org',a.organization_id,'active',a.is_active,
    'sessions',(SELECT json_agg(s.id ORDER BY s.id) FROM control.customer_sessions s
                WHERE s.account_id=a.id AND s.revoked_at IS NOT NULL))
    FROM control.identity_accounts a JOIN control.external_identities e ON e.account_id=a.id
    WHERE e.issuer=:'issuer' AND e.subject=:'subject' || '-restore-suspension')
 )::text;""")
        evidence = json.loads(raw)
        expected = {'admin': {'session': admin_session,
                              'account': sql("SELECT account_id FROM control.customer_sessions WHERE id=:'session';"),
                              'org': organization},
                    'suspension': {'account': suspended_account,
                                   'org': suspension_org, 'active': False,
                                   'sessions': sorted(suspension_sessions)}}
        if evidence != expected:
            raise RuntimeError('Authoritative denial evidence incomplete or mismatched')

        # One quarantined transaction; validate exact account/organization and
        # session bindings before making any change. Never apply evidence to
        # a different account merely because a provider subject resembles it.
        def apply(evidence):
            return restored("""BEGIN;
CREATE TEMP TABLE restore_evidence AS SELECT :'evidence'::jsonb AS data,
 :'issuer'::text AS issuer, :'subject'::text AS subject, :'sid'::text AS sid,
 :'admin_session'::uuid AS admin_session, :'suspended_account'::uuid AS suspended_account;
DO $check$
DECLARE d jsonb := (SELECT data FROM restore_evidence);
BEGIN
 IF NOT EXISTS (
   SELECT 1 FROM control.customer_sessions s
   JOIN control.customer_session_bindings b ON b.session_id=s.id AND b.account_id=s.account_id
   CROSS JOIN restore_evidence r
   WHERE s.id=r.admin_session AND b.issuer=r.issuer AND b.subject=r.subject
   AND b.provider_session_id=r.sid || '-restore-admin'
   AND s.id=(d->'admin'->>'session')::uuid
   AND s.account_id=(d->'admin'->>'account')::uuid
   AND s.organization_id=(d->'admin'->>'org')::uuid
 ) OR NOT EXISTS (
   SELECT 1 FROM control.identity_accounts a
   JOIN control.external_identities e ON e.account_id=a.id
   CROSS JOIN restore_evidence r
   WHERE a.id=r.suspended_account AND e.issuer=r.issuer AND e.subject=r.subject || '-restore-suspension'
   AND a.id=(d->'suspension'->>'account')::uuid
   AND a.organization_id=(d->'suspension'->>'org')::uuid
 ) OR d->'suspension'->'active' IS DISTINCT FROM 'false'::jsonb
 OR (SELECT jsonb_agg(s.id ORDER BY s.id) FROM control.customer_sessions s
     WHERE s.account_id=(d->'suspension'->>'account')::uuid
     AND s.organization_id=(d->'suspension'->>'org')::uuid)
    IS DISTINCT FROM d->'suspension'->'sessions'
 THEN RAISE EXCEPTION 'Restore denial scope mismatch'; END IF;
END
$check$;
UPDATE control.identity_accounts SET is_active=false WHERE id=:'suspended_account';
SELECT control.revoke_customer_session(:'issuer',:'subject',:'sid' || '-restore-admin');
COMMIT;""", '-v', 'evidence=' + json.dumps(evidence, separators=(',', ':')))

        # Verify mismatched evidence cannot partially change the restored state.
        wrong = json.loads(json.dumps(evidence))
        wrong['admin']['org'] = expected['suspension']['org']
        try:
            apply(wrong)
        except RuntimeError as error:
            if str(error) != 'Disposable control fixture command failed: exec':
                raise
        else:
            raise RuntimeError('Restore accepted mismatched organization evidence')
        unchanged = restored("""SELECT
 (SELECT count(*) FROM control.customer_sessions WHERE id=:'admin_session' AND revoked_at IS NULL),
 (SELECT count(*) FROM control.identity_accounts WHERE id=:'suspended_account' AND is_active),
 (SELECT count(*) FROM control.customer_sessions WHERE account_id=:'suspended_account' AND revoked_at IS NULL);""")
        if unchanged != '1|1|2':
            raise RuntimeError('Rejected restore evidence partially changed state')
        assert_quarantine()

        if apply(evidence) != 't' or apply(evidence) != 't':
            raise RuntimeError('Restore account denial replay failed')
        after = restored("""SELECT
 (SELECT count(*) FROM control.customer_sessions WHERE id=:'session' AND revoked_at IS NOT NULL),
 (SELECT count(*) FROM control.customer_sessions WHERE id=:'other' AND revoked_at IS NULL),
 (SELECT count(*) FROM control.customer_sessions WHERE id=:'admin_session' AND revoked_at IS NOT NULL),
 (SELECT count(*) FROM control.identity_accounts WHERE id=:'suspended_account' AND NOT is_active),
 (SELECT count(*) FROM control.customer_sessions WHERE account_id=:'suspended_account' AND revoked_at IS NOT NULL),
 (SELECT count(*) FROM control.account_state_audit WHERE account_id=:'suspended_account' AND event_type='suspended'),
 (SELECT count(*) FROM control.session_lifecycle_audit WHERE event_type='revoked');""")
        if after != '1|1|1|1|2|1|4':
            raise RuntimeError('Restored admin/suspension denial or audit mismatch')
        denied = restored("""SET ROLE platform_session_writer;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-restore-admin',:'org',to_timestamp(:'auth'::double precision)) IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject' || '-restore-suspension',:'sid' || '-new', 
 :'suspension_org',to_timestamp(:'auth'::double precision)) IS NULL;
RESET ROLE;""")
        if denied.splitlines() != ['t','t']:
            raise RuntimeError('Restored revoked or suspended account could be issued a session')
        assert_quarantine()
        print('PASS: actual stale restore preserves targeted admin revocation and multi-device suspension, rejects mismatched scope, exact retry preserves audit and other device', flush=True)

    def complete():
        reconcile()
        reconcile_account_denials()

    # Missing receipt test calls complete before any new denial changes.
    return complete
