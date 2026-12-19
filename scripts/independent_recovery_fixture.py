"""Recover synthetic committed security state on a new PostgreSQL cluster.

Only called after the disposable live logout and restore tests. The original
Compose project and volume are removed before the recovery cluster is created.
No operational backup job or permission to serve restored data is provided.
"""
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import uuid


TABLES = (
    'schema_migrations', 'templates', 'organizations', 'identity_accounts',
    'organization_memberships', 'external_identities', 'customer_sessions',
    'customer_session_bindings', 'session_lifecycle_audit', 'account_state_audit',
    'provider_session_logout_barriers', 'provider_logout_receipts',
)


def snapshot_query():
    # Fixed trusted identifiers. Compare complete rows including original audit
    # timestamps and IDs, not just counts or regenerated audit entries.
    fields = ','.join(
        f"'{table}',(SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY "
        f"to_jsonb(t)::text COLLATE \"C\"),'[]'::jsonb) FROM control.{table} t)"
        for table in TABLES)
    return 'SELECT jsonb_build_object(' + fields + ')::text;'


def verify_independent_recovery(run, sql, prefix, work, env, issuer, subject, sid, org, other_org, root):
    project = prefix[prefix.index('-p') + 1]
    if not re.fullmatch(r'livecontrol[0-9a-f]{12}', project):
        raise RuntimeError('Refusing source removal outside a disposable fixture')
    expected = json.loads(sql(snapshot_query()))
    if (len(expected['identity_accounts']) != 2 or
            len(expected['customer_sessions']) != 5 or
            sum(s['revoked_at'] is not None for s in expected['customer_sessions']) != 4 or
            len(expected['provider_logout_receipts']) != 1 or
            len(expected['provider_session_logout_barriers']) != 1 or
            len(expected['account_state_audit']) != 1):
        raise RuntimeError('Unexpected independent recovery source state')

    # Add a second active device before the backup, so post-backup revocation
    # can be exercised without sacrificing the existing unaffected device.
    late_session = sql("""SELECT control.issue_customer_session(
 :'issuer', :'subject', :'sid' || '-post-backup', :'org')::text;""")
    if not late_session:
        raise RuntimeError('Post-backup fixture device issuance failed')
    expected = json.loads(sql(snapshot_query()))
    if len(expected['customer_sessions']) != 6:
        raise RuntimeError('Unexpected post-backup fixture baseline')

    # Synthetic fixture only: a bounded AES-256-GCM envelope, ephemeral
    # key separate from encrypted backup, no plaintext dump written to disk.
    key = secrets.token_hex(32)
    probe = root / 'tests/Platform.LiveIdentity.Probe/bin/Release/net10.0/Platform.LiveIdentity.Probe.dll'

    def crypt(mode, data, secret=key, reject=False):
        result = subprocess.run(
            ['dotnet', str(probe), mode], input=data, capture_output=True,
            cwd=root, env=dict(env, PROBE_BACKUP_KEY=secret), timeout=45)
        if reject:
            if result.returncode != 1 or result.stdout or result.stderr.strip() != b'Backup fixture operation rejected.':
                raise RuntimeError('Invalid encrypted backup was not rejected without plaintext')
            return None
        if result.returncode or not result.stdout:
            raise RuntimeError('Authenticated backup fixture operation failed')
        return result.stdout

    with tempfile.TemporaryDirectory(prefix='control-recovery-') as tmp:
        backup = Path(tmp) / 'committed.encrypted'
        result = subprocess.run(
            [*prefix, 'exec', '-T', 'postgres', 'sh', '-ec',
             'export PGPASSWORD="$POSTGRES_PASSWORD"; exec pg_dump -h 127.0.0.1 '
             '-U platform_bootstrap -d platform_control -Fc'],
            cwd=work, env=env, capture_output=True, timeout=90)
        if result.returncode or not result.stdout or len(result.stdout) > 16 * 1024 * 1024:
            raise RuntimeError('Committed fixture backup failed')
        digest = hashlib.sha256(result.stdout).digest()
        encrypted = crypt('backup-encrypt', result.stdout)
        if encrypted == crypt('backup-encrypt', result.stdout):
            raise RuntimeError('Backup encryption nonce was reused')
        del result
        # Reject modifications of format header, nonce, tag and ciphertext,
        # truncated envelope and a different independent key.
        for offset in (0, len(b'PLATFORM-FIXTURE-BACKUP-1'),
                       len(b'PLATFORM-FIXTURE-BACKUP-1') + 12, len(encrypted) - 1):
            changed = bytearray(encrypted)
            changed[offset] ^= 1
            crypt('backup-decrypt', bytes(changed), reject=True)
        crypt('backup-decrypt', encrypted[:-1], reject=True)
        crypt('backup-decrypt', encrypted, secrets.token_hex(32), reject=True)
        crypt('backup-decrypt', encrypted, '', reject=True)
        # Boundary and malformed-key checks exercise the actual probe, not mocks.
        for invalid_key in ('zz' * 32, '00' * 31, '00' * 33):
            crypt('backup-decrypt', encrypted, invalid_key, reject=True)
        for invalid_payload in (b'', b'x', b'PLATFORM-FIXTURE-BACKUP-1'):
            crypt('backup-decrypt', invalid_payload, reject=True)
        crypt('backup-encrypt', b'', reject=True)
        crypt('backup-encrypt', b'x' * (16 * 1024 * 1024 + 1), reject=True)
        boundary = b'x' * (16 * 1024 * 1024)
        boundary_envelope = crypt('backup-encrypt', boundary)
        if crypt('backup-decrypt', boundary_envelope) != boundary:
            raise RuntimeError('Maximum supported backup size round trip failed')
        crypt('backup-decrypt', boundary_envelope + b'x', reject=True)
        del boundary, boundary_envelope
        print('PASS: backup envelope size boundaries and malformed keys verified', flush=True)
        backup.write_bytes(encrypted)
        if hashlib.sha256(crypt('backup-decrypt', backup.read_bytes())).digest() != digest:
            raise RuntimeError('Encrypted backup round trip failed')
        del encrypted
        print('PASS: actual committed PostgreSQL backup encrypted with AES-256-GCM; modified/truncated envelopes and wrong key rejected without plaintext', flush=True)

        # Commit a synthetic logout receipt AFTER the base backup. This tests
        # the database capability, not a second real provider callback.
        late_event = uuid.uuid4().hex
        if sql("SELECT control.apply_provider_logout_event(:'issuer',:'subject',:'sid' || '-post-backup','" + late_event + "');") != 't':
            raise RuntimeError('Post-backup receipt commit failed')
        raw = sql("""SELECT jsonb_build_object(
 'issuer',r.issuer,'subject',r.subject,'sid',r.provider_session_id,
 'event',r.event_id,'session',s.id,'account',s.account_id,'org',s.organization_id)::text
 FROM control.provider_logout_receipts r
 JOIN control.customer_session_bindings b ON b.issuer=r.issuer AND b.subject=r.subject AND b.provider_session_id=r.provider_session_id
 JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=b.account_id
 WHERE r.issuer=:'issuer' AND r.subject=:'subject'
 AND r.provider_session_id=:'sid' || '-post-backup' AND s.revoked_at IS NOT NULL;""")
        evidence = json.loads(raw)
        if evidence['event'] != late_event or evidence['session'] != late_session:
            raise RuntimeError('Post-backup committed evidence mismatch')
        journal_key = secrets.token_hex(32)
        journal = Path(tmp) / 'post-backup.encrypted'
        def encode_journal(record):
            return crypt('backup-encrypt', json.dumps(record, sort_keys=True).encode(), journal_key)
        journal.write_bytes(encode_journal({'backup_sha256': digest.hex(), 'receipt': evidence}))
        del evidence, raw, late_event
        print('PASS: post-backup committed denial captured in separately encrypted fixture journal', flush=True)

        run('down', '-v', '--remove-orphans')
        # Check successful Docker responses, not an ambiguous failed inspect.
        for args in (['volume', 'ls', '-q'], ['ps', '-aq']):
            result = subprocess.run(
                ['docker', *args, '--filter', 'label=com.docker.compose.project=' + project],
                cwd=work, env=env, capture_output=True, text=True, timeout=30)
            if result.returncode or result.stdout.strip():
                raise RuntimeError('Source database containers or volumes still exist')
        print('PASS: actual original disposable database containers and volumes removed; committed backup survives outside source', flush=True)

        recovery_prefix = list(prefix)
        recovery_prefix[recovery_prefix.index('-p') + 1] = 'liverecovery' + uuid.uuid4().hex[:12]
        recovery_env = dict(env)
        for role in ('BOOTSTRAP', 'MIGRATOR', 'RUNTIME'):
            recovery_env['PLATFORM_' + role + '_PASSWORD'] = secrets.token_hex(32)

        def recovery(*args, input_text=None, timeout=180):
            result = subprocess.run(
                [*recovery_prefix, *args], cwd=work, env=recovery_env,
                input=input_text, capture_output=True, text=True, timeout=timeout)
            if result.returncode:
                raise RuntimeError('Independent recovery fixture command failed: ' + args[0])
            return result.stdout.strip()

        def restored(statement, *values):
            return recovery('exec', '-T', 'postgres', 'sh', '-ec',
                'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 '
                '-U platform_bootstrap -d security_recovery_fixture -v ON_ERROR_STOP=1 -Atq "$@"',
                'sh', '-v', 'issuer=' + issuer, '-v', 'subject=' + subject, '-v', 'sid=' + sid,
                '-v', 'org=' + org, '-v', 'other_org=' + other_org, *values, input_text=statement)

        try:
            recovery('up', '-d', '--wait', 'postgres', timeout=300)
            # Restore object ACL references using the same role names but no
            # original credentials. A fresh bootstrap has created other roles.
            recovery('exec', '-T', 'postgres', 'sh', '-ec',
                'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 '
                '-U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
                input_text="""CREATE ROLE platform_logout_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE DATABASE security_recovery_fixture TEMPLATE template0;
REVOKE ALL ON DATABASE security_recovery_fixture FROM PUBLIC;
REVOKE CONNECT ON DATABASE security_recovery_fixture FROM platform_runtime,platform_logout_runtime,platform_migrator;
""")
            plaintext = crypt('backup-decrypt', backup.read_bytes())
            if hashlib.sha256(plaintext).digest() != digest:
                raise RuntimeError('Committed backup integrity mismatch')
            result = subprocess.run(
                [*recovery_prefix, 'exec', '-T', 'postgres', 'sh', '-ec',
                 'export PGPASSWORD="$POSTGRES_PASSWORD"; exec pg_restore -h 127.0.0.1 '
                 '-U platform_bootstrap -d security_recovery_fixture --exit-on-error --single-transaction'],
                cwd=work, env=recovery_env, input=plaintext, capture_output=True, timeout=90)
            del plaintext
            if result.returncode:
                raise RuntimeError('Independent committed backup restoration failed')

            if json.loads(restored(snapshot_query())) != expected:
                raise RuntimeError('Recovered security rows or audit timestamps differ from committed source')
            if restored("""SELECT
 has_database_privilege('platform_runtime',current_database(),'CONNECT'),
 has_database_privilege('platform_migrator',current_database(),'CONNECT'),
 has_database_privilege('platform_logout_runtime',current_database(),'CONNECT'),
 has_table_privilege('platform_runtime','control.customer_sessions','UPDATE'),
 has_function_privilege('platform_runtime','control.apply_provider_logout_event(text,text,text,text)','EXECUTE');""") != 'f|f|f|f|f':
                raise RuntimeError('Independent recovery quarantine or privileges failed')
            recovery('exec', '-T', 'postgres', 'sh', '-ec', """
export PGPASSWORD="$PLATFORM_RUNTIME_PASSWORD"
if output=$(psql -X -h 127.0.0.1 -U platform_runtime -d security_recovery_fixture -Atc 'SELECT 1' 2>&1); then
    exit 1
fi
case "$output" in
    *"permission denied for database"*) exit 0 ;;
    *) exit 1 ;;
esac
""")
            # Exercise the actual restored database functions with the restricted
            # role. Roll back so the final snapshot is still exact.
            result = restored("""BEGIN;
SET LOCAL ROLE platform_session_writer;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid',:'org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-restore-admin',:'org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject' || '-restore-suspension',:'sid' || '-suspend-1',:'other_org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject' || '-restore-suspension',:'sid' || '-suspend-2',:'other_org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject' || '-restore-suspension',:'sid' || '-new',:'other_org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-restore-other',:'org') IS NOT NULL;
ROLLBACK;""")
            if result.splitlines() != ['t'] * 6 or json.loads(restored(snapshot_query())) != expected:
                raise RuntimeError('Recovered session denial, unaffected device or rollback failed')
            print('PASS: fresh PostgreSQL cluster restored committed security rows and original audit timestamps after source loss; revoked/suspended denied, unrelated device active, runtime quarantined', flush=True)

            # The restored base still has the late device active. Never grant
            # runtime CONNECT; a missing or invalid journal blocks reconciliation.
            target = json.loads(restored("""SELECT jsonb_build_object(
 'issuer',b.issuer,'subject',b.subject,'sid',b.provider_session_id,
 'session',s.id,'account',s.account_id,'org',s.organization_id)::text
 FROM control.customer_session_bindings b JOIN control.customer_sessions s
 ON s.id=b.session_id AND s.account_id=b.account_id
 WHERE b.issuer=:'issuer' AND b.subject=:'subject'
 AND b.provider_session_id=:'sid' || '-post-backup';"""))
            if target['session'] != late_session:
                raise RuntimeError('Restored post-backup target mismatch')

            def read_journal(path):
                if not path.is_file():
                    raise ValueError('Missing post-backup journal')
                record = json.loads(crypt('backup-decrypt', path.read_bytes(), journal_key))
                if not isinstance(record, dict) or set(record) != {'backup_sha256', 'receipt'} or record['backup_sha256'] != digest.hex():
                    raise ValueError('Post-backup journal checkpoint mismatch')
                receipt = record['receipt']
                if not isinstance(receipt, dict) or set(receipt) != set(target) | {'event'}:
                    raise ValueError('Post-backup receipt shape mismatch')
                if any(receipt[k] != v for k, v in target.items()) or not isinstance(receipt['event'], str) or not re.fullmatch(r'[0-9a-f]{32}', receipt['event']):
                    raise ValueError('Post-backup receipt scope mismatch')
                return receipt

            def apply_journal(path):
                receipt = read_journal(path)
                return restored("""BEGIN;
SET LOCAL ROLE platform_logout_runtime;
SELECT control.apply_provider_logout_event(:'issuer',:'subject',:'sid' || '-post-backup',:'late_event');
COMMIT;""", '-v', 'late_event=' + receipt['event'])

            # Authenticated but wrong checkpoint/scope must also be rejected,
            # and failed validation must leave every baseline row unchanged.
            valid = read_journal(journal)
            wrong = Path(tmp) / 'wrong.encrypted'
            for record in (
                {'backup_sha256': '0' * 64, 'receipt': valid},
                {'backup_sha256': digest.hex(), 'receipt': dict(valid, org=other_org)},
            ):
                wrong.write_bytes(encode_journal(record))
                try:
                    apply_journal(wrong)
                except ValueError:
                    pass
                else:
                    raise RuntimeError('Wrong journal was accepted')
            try:
                apply_journal(Path(tmp) / 'missing.encrypted')
            except ValueError:
                pass
            else:
                raise RuntimeError('Missing journal was accepted')
            if json.loads(restored(snapshot_query())) != expected:
                raise RuntimeError('Rejected journal changed restored state')

            if apply_journal(journal) != 't':
                raise RuntimeError('Post-backup receipt replay failed')
            after = json.loads(restored(snapshot_query()))
            if apply_journal(journal) != 't' or json.loads(restored(snapshot_query())) != after:
                raise RuntimeError('Post-backup replay was not idempotent')
            for table in TABLES:
                if table not in ('customer_sessions', 'session_lifecycle_audit',
                                 'provider_session_logout_barriers', 'provider_logout_receipts') and after[table] != expected[table]:
                    raise RuntimeError('Post-backup replay changed unrelated registry state')
            before_sessions = {row['id']: row for row in expected['customer_sessions']}
            after_sessions = {row['id']: row for row in after['customer_sessions']}
            if (before_sessions.keys() != after_sessions.keys() or
                    before_sessions[late_session]['revoked_at'] is not None or
                    after_sessions[late_session]['revoked_at'] is None or
                    any(after_sessions[k] != v for k, v in before_sessions.items() if k != late_session)):
                raise RuntimeError('Post-backup replay affected unrelated sessions')
            for table in ('session_lifecycle_audit', 'provider_session_logout_barriers', 'provider_logout_receipts'):
                if len(after[table]) != len(expected[table]) + 1 or any(row not in after[table] for row in expected[table]):
                    raise RuntimeError('Post-backup replay audit or receipt mismatch')
            if restored("""BEGIN;
SET LOCAL ROLE platform_session_writer;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-post-backup',:'org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-restore-other',:'org') IS NOT NULL;
ROLLBACK;""").splitlines() != ['t', 't']:
                raise RuntimeError('Post-backup denial or unaffected device failed')
            if restored("""SELECT
 has_database_privilege('platform_runtime',current_database(),'CONNECT'),
 has_database_privilege('platform_migrator',current_database(),'CONNECT'),
 has_database_privilege('platform_logout_runtime',current_database(),'CONNECT');""") != 'f|f|f':
                raise RuntimeError('Post-backup reconciliation lost quarantine')
            print('PASS: post-backup denial recovered from encrypted journal after source loss; missing/mismatched evidence rejected, replay idempotent, unrelated device active, quarantine preserved', flush=True)
        finally:
            recovery('down', '-v', '--remove-orphans')
            print('PASS: independent recovery environment removed', flush=True)
