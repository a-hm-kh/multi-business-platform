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

        def restored(statement):
            return recovery('exec', '-T', 'postgres', 'sh', '-ec',
                'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 '
                '-U platform_bootstrap -d security_recovery_fixture -v ON_ERROR_STOP=1 -Atq "$@"',
                'sh', '-v', 'issuer=' + issuer, '-v', 'subject=' + subject, '-v', 'sid=' + sid,
                '-v', 'org=' + org, '-v', 'other_org=' + other_org, input_text=statement)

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
        finally:
            recovery('down', '-v', '--remove-orphans')
            print('PASS: independent recovery environment removed', flush=True)
