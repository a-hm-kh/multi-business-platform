"""Disposable PostgreSQL lifecycle concurrency checks. Never run on real data."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import subprocess
import time
import uuid

def verify_logout_barrier(root):
    account, org = str(uuid.uuid4()), str(uuid.uuid4())
    issuer = 'https://logout-fixture.invalid'
    subject = 'fixture-' + uuid.uuid4().hex
    auth = int(time.time())
    # Values interpolated below are internally generated UUIDs and fixed strings only.
    def sql(statement):
        result = subprocess.run(
            ['docker','compose','exec','-T','postgres','sh','-ec',
             'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1 -Atq'],
            cwd=root,input=statement,capture_output=True,text=True,timeout=60)
        if result.returncode:
            raise RuntimeError('Logout barrier fixture SQL failed: '+result.stderr[-1800:])
        return result.stdout.strip()

    def check(condition, message):
        if not condition:
            raise RuntimeError(message)

    def call(expression):
        return sql('BEGIN; SET LOCAL ROLE platform_session_writer; SELECT '+expression+'; COMMIT;')

    def issue(sid):
        return call(f"control.issue_customer_session('{issuer}','{subject}','{sid}','{org}',to_timestamp({auth}))")

    def logout(sid):
        return call(f"control.record_provider_logout('{issuer}','{subject}','{sid}')")

    def parallel(*operations):
        gate = Barrier(len(operations), timeout=15)
        def execute(operation):
            gate.wait()
            return operation()
        with ThreadPoolExecutor(max_workers=len(operations)) as pool:
            return list(pool.map(execute, operations))

    check(sql("SELECT count(*) FROM control.identity_accounts") == '0', 'Requires empty disposable registry')
    check(sql("SELECT count(*) FROM control.organizations") == '0', 'Requires empty disposable registry')
    sql(f"""BEGIN;
INSERT INTO control.identity_accounts(id,is_active) VALUES ('{account}',true);
INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES ('{org}','Logout fixture','restaurant','active','USD','UTC','en');
INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES ('{account}','{org}',true);
INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES ('{issuer}','{subject}','{account}',true);
COMMIT;""")
    try:
        check(logout('before') == 't' and logout('before') == 't', 'Pre-issuance logout not idempotent')
        check(issue('before') == '', 'Logged-out provider session issued')
        ids = parallel(*[lambda: issue('duplicate') for _ in range(4)])
        check(bool(ids[0]) and len(set(ids)) == 1, 'Concurrent issuance did not converge')
        check(logout('duplicate') == 't' and issue('duplicate') == '', 'Existing session revived after logout')
        for index in range(5):
            sid = 'race-' + str(index)
            results = parallel(lambda: issue(sid), lambda: logout(sid))
            check(results[1] == 't' and issue(sid) == '', 'Concurrent logout/issuance left usable session')
        check(sql(f"""SELECT count(*) FROM control.customer_session_bindings b
JOIN control.customer_sessions s ON s.id=b.session_id
WHERE b.issuer='{issuer}' AND b.subject='{subject}' AND s.revoked_at IS NULL""") == '0',
              'Active session remains after logout')
        check(sql(f"SELECT count(*) FROM control.provider_session_logout_barriers WHERE issuer='{issuer}' AND subject='{subject}'") == '7',
              'Logout barrier duplicates or omissions')
        check(sql(f"""SELECT count(*) FROM control.customer_sessions s
WHERE s.account_id='{account}' AND
((SELECT count(*) FROM control.session_lifecycle_audit a WHERE a.session_id=s.id AND a.event_type='issued')<>1 OR
 (SELECT count(*) FROM control.session_lifecycle_audit a WHERE a.session_id=s.id AND a.event_type='revoked')<>1)""") == '0',
              'Concurrent lifecycle audit mismatch')
        sql("""BEGIN;
SET LOCAL ROLE platform_session_writer;
DO $test$
BEGIN
 BEGIN
  PERFORM control.issue_customer_session_core('a','b','c',gen_random_uuid());
  RAISE EXCEPTION 'Core issuance accessible to writer';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 BEGIN
  DELETE FROM control.provider_session_logout_barriers WHERE false;
  RAISE EXCEPTION 'Writer can delete logout barriers';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
END
$test$;
RESET ROLE;
SET LOCAL ROLE platform_runtime;
DO $test$
BEGIN
 BEGIN
  PERFORM control.record_provider_logout('a','b','c');
  RAISE EXCEPTION 'Runtime can record logout';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
END
$test$;
ROLLBACK;""")
        print('PASS: provider logout-before-issuance, concurrent issue/logout, idempotency, audit and role restrictions')
    finally:
        sql(f"""BEGIN;
DELETE FROM control.session_lifecycle_audit WHERE session_id IN (SELECT id FROM control.customer_sessions WHERE account_id='{account}');
DELETE FROM control.customer_session_bindings WHERE account_id='{account}';
DELETE FROM control.customer_sessions WHERE account_id='{account}';
DELETE FROM control.provider_session_logout_barriers WHERE issuer='{issuer}' AND subject='{subject}';
DELETE FROM control.external_identities WHERE account_id='{account}';
DELETE FROM control.organization_memberships WHERE account_id='{account}';
DELETE FROM control.identity_accounts WHERE id='{account}';
DELETE FROM control.organizations WHERE id='{org}';
COMMIT;""")
    check(sql("SELECT count(*) FROM control.provider_session_logout_barriers") == '0', 'Barrier fixture cleanup failed')
    print('PASS: concurrent lifecycle fixture cleanup')
