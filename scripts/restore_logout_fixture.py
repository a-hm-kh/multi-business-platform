"""Actual logical backup/restore test, callable only from the disposable live fixture.

This deliberately does not implement a production restore worker or authorization
to reopen a restored database. No raw tokens are copied to the restore test.
"""
import json

def quarantined_restore(run, sql, issuer, subject, sid, organization, session):
    # All commands run inside the uniquely named disposable control Compose stack.
    # An unrelated device remains active to detect accidental broad revocation.
    other = sql("""SELECT control.issue_customer_session(
 :'issuer', :'subject', :'sid' || '-restore-other', :'org')::text;""")
    if not other:
        raise RuntimeError('Restore fixture second session issuance failed')

    def restored(statement, *values):
        return run('exec', '-T', 'postgres', 'sh', '-ec',
                   'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 '
                   '-U platform_bootstrap -d security_restore_fixture -v ON_ERROR_STOP=1 -Atq "$@"',
                   'sh', '-v', 'issuer=' + issuer, '-v', 'subject=' + subject,
                   '-v', 'sid=' + sid, '-v', 'org=' + organization, '-v', 'session=' + session,
                   '-v', 'other=' + other, *values, input_text=statement)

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
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid',:'org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-restore-other',:'org')=:'other'::uuid;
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

    return reconcile
