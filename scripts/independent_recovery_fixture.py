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
import sys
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


# POSIX test-only publisher. A single worker owns a private temporary directory.
# A journal and its checkpoint become visible together via directory rename.
# No source outbox deletion or production acknowledgement is performed.
PUBLISH_WORKER = r"""
import json
import os
from pathlib import Path
import sys
import tempfile

root = Path(sys.argv[1])
fault = sys.argv[2]
payload = json.load(sys.stdin)
files = {name: bytes.fromhex(payload[name]) for name in
         ('post-backup.encrypted', 'terminal.encrypted')}
final = root / 'published'

def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

if final.exists():
    if not final.is_dir() or set(p.name for p in final.iterdir()) != set(files):
        sys.exit(41)
    if any((final / name).read_bytes() != data for name, data in files.items()):
        sys.exit(41)
    sync_dir(final)
    sync_dir(root)
else:
    stage = Path(tempfile.mkdtemp(prefix='staging-', dir=root))
    for index, (name, data) in enumerate(files.items()):
        with (stage / name).open('xb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if index == 0 and fault == 'after-first-file':
            os._exit(71)
    sync_dir(stage)
    if fault == 'before-rename':
        os._exit(72)
    stage.rename(final)
    sync_dir(root)
    if fault == 'after-rename':
        os._exit(73)
print('published')
"""


def verify_publication(root, journal_bytes, checkpoint_bytes, cwd, env):
    # Only encrypted payloads cross the publisher process boundary.
    payload = json.dumps({'post-backup.encrypted': journal_bytes.hex(),
                          'terminal.encrypted': checkpoint_bytes.hex()})
    final = root / 'published'

    def publish(fault, code, data=payload):
        result = subprocess.run(
            [sys.executable, '-c', PUBLISH_WORKER, str(root), fault],
            input=data, text=True, capture_output=True, cwd=cwd, env=env, timeout=30)
        if result.returncode != code or result.stderr or result.stdout.strip() != ('published' if code == 0 else ''):
            raise RuntimeError('Unexpected fixture publisher result')

    for fault, code in (('after-first-file', 71), ('before-rename', 72)):
        publish(fault, code)
        if final.exists():
            raise RuntimeError('Partial journal bundle became visible')
    publish('after-rename', 73)
    if not final.is_dir():
        raise RuntimeError('Published journal bundle missing after worker exit')
    publish('none', 0)
    # Different ciphertext bytes must not silently overwrite an accepted bundle.
    conflict = json.dumps({'post-backup.encrypted': journal_bytes.hex(),
                           'terminal.encrypted': (checkpoint_bytes + b'x').hex()})
    publish('none', 41, conflict)
    journal, checkpoint = final / 'post-backup.encrypted', final / 'terminal.encrypted'
    if journal.read_bytes() != journal_bytes or checkpoint.read_bytes() != checkpoint_bytes:
        raise RuntimeError('Published bundle changed on retry or conflict')
    return journal, checkpoint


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
    late_sessions = sql("""SELECT control.issue_customer_session(
 :'issuer', :'subject', :'sid' || '-post-backup-' || n, :'org')::text
 FROM generate_series(1,2) n;""").splitlines()
    if len(late_sessions) != 2 or not all(late_sessions) or len(set(late_sessions)) != 2:
        raise RuntimeError('Post-backup fixture device issuance failed')
    expected = json.loads(sql(snapshot_query()))
    if len(expected['customer_sessions']) != 7:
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

        # Install a disposable, logged transactional outbox AFTER the base
        # backup. It is intentionally not a production migration or grant.
        def maintenance(statement):
            return run('exec', '-T', 'postgres', 'sh', '-ec',
                'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 '
                '-U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1 -Atq',
                input_text=statement)

        maintenance("""BEGIN;
CREATE SCHEMA recovery_fixture;
REVOKE ALL ON SCHEMA recovery_fixture FROM PUBLIC;
CREATE TABLE recovery_fixture.receipt_outbox (
 issuer text NOT NULL, subject text NOT NULL, provider_session_id text NOT NULL,
 event_id text NOT NULL, PRIMARY KEY (issuer,event_id)
);
REVOKE ALL ON TABLE recovery_fixture.receipt_outbox FROM PUBLIC;
CREATE TABLE recovery_fixture.export_ack (
 singleton boolean PRIMARY KEY CHECK (singleton),
 base_sha256 text NOT NULL CHECK (base_sha256 ~ '^[0-9a-f]{64}
CREATE FUNCTION recovery_fixture.capture_receipt() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 BEGIN
  INSERT INTO recovery_fixture.receipt_outbox(issuer,subject,provider_session_id,event_id)
  VALUES (NEW.issuer,NEW.subject,NEW.provider_session_id,NEW.event_id);
  RETURN NEW;
 END;
 $fn$;
REVOKE ALL ON FUNCTION recovery_fixture.capture_receipt() FROM PUBLIC;
CREATE TRIGGER fixture_receipt_outbox AFTER INSERT ON control.provider_logout_receipts
 FOR EACH ROW EXECUTE FUNCTION recovery_fixture.capture_receipt();
COMMIT;""")
        if maintenance("""SELECT
 has_schema_privilege('platform_runtime','recovery_fixture','USAGE'),
 has_table_privilege('platform_runtime','recovery_fixture.receipt_outbox','SELECT'),
 has_table_privilege('platform_logout_runtime','recovery_fixture.receipt_outbox','INSERT'),
 has_function_privilege('platform_logout_runtime','recovery_fixture.capture_receipt()','EXECUTE'),
 has_table_privilege('platform_runtime','recovery_fixture.export_ack','SELECT'),
 has_table_privilege('platform_logout_runtime','recovery_fixture.export_ack','INSERT');""") != 'f|f|f|f|f|f':
            raise RuntimeError('Fixture outbox privileges not isolated')

        events = [uuid.uuid4().hex for _ in range(2)]

        def receipt_statement(n):
            return ("SELECT control.apply_provider_logout_event(:'issuer',:'subject',"
                    ":'sid' || '-post-backup-" + str(n) + "','" + events[n - 1] + "');")

        # Prove a rolled-back denial never appears as exportable evidence.
        if sql('BEGIN;\n' + receipt_statement(1) + '\nROLLBACK;') != 't':
            raise RuntimeError('Rolled-back receipt test failed')
        if (maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '0'
                or json.loads(sql(snapshot_query())) != expected):
            raise RuntimeError('Rolled-back denial escaped into outbox or source state')

        for n in (1, 2):
            if sql(receipt_statement(n)) != 't' or sql(receipt_statement(n)) != 't':
                raise RuntimeError('Post-backup receipt commit or exact retry failed')
        if maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '2':
            raise RuntimeError('Committed receipt capture or exact retry failed')

        # Simulate exporter downtime: stop the source before exporting a
        # journal, restart with the same volume, then read the durable outbox.
        run('stop', 'postgres')
        run('up', '-d', '--wait', 'postgres', timeout=300)
        if maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '2':
            raise RuntimeError('Committed outbox lost on source restart')
        raw = maintenance("""SELECT jsonb_agg(jsonb_build_object(
 'issuer',r.issuer,'subject',r.subject,'sid',r.provider_session_id,
 'event',r.event_id,'session',s.id,'account',s.account_id,'org',s.organization_id)
 ORDER BY r.provider_session_id)::text
 FROM recovery_fixture.receipt_outbox r
 JOIN control.provider_logout_receipts p
 ON p.issuer=r.issuer AND p.event_id=r.event_id AND p.subject=r.subject
 AND p.provider_session_id=r.provider_session_id
 JOIN control.customer_session_bindings b ON b.issuer=r.issuer AND b.subject=r.subject AND b.provider_session_id=r.provider_session_id
 JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=b.account_id
 WHERE s.revoked_at IS NOT NULL;""")
        evidence = json.loads(raw)
        if ([r['event'] for r in evidence] != events or
                [r['session'] for r in evidence] != late_sessions):
            raise RuntimeError('Post-backup committed evidence mismatch')
        print('PASS: transactional outbox captures committed receipts once, excludes rolled-back events, and survives source restart before export', flush=True)
        journal_key = secrets.token_hex(32)
        checkpoint_key = secrets.token_hex(32)

        def canonical(value):
            return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()

        def encode_journal(record):
            return crypt('backup-encrypt', canonical(record), journal_key)

        def journal_record(receipts):
            return {'backup_sha256': digest.hex(), 'entries': [
                {'sequence': i, 'receipt': receipt}
                for i, receipt in enumerate(receipts, 1)]}

        record = journal_record(evidence)
        terminal = {'backup_sha256': digest.hex(), 'count': len(record['entries']),
                    'journal_sha256': hashlib.sha256(canonical(record)).hexdigest()}
        journal_bytes = encode_journal(record)
        terminal_bytes = crypt('backup-encrypt', canonical(terminal), checkpoint_key)
        journal_digest = hashlib.sha256(journal_bytes).hexdigest()
        terminal_digest = hashlib.sha256(terminal_bytes).digest()

        def ack_count():
            return maintenance('SELECT count(*) FROM recovery_fixture.export_ack;')

        def acknowledge(journal_path, checkpoint_path, rollback=False, conflict=False):
            # Do not record success based only on the publisher response.
            # Read back the published ciphertexts, authenticate both, and match
            # the full source-derived record and pinned terminal commitment.
            if not journal_path.is_file() or not checkpoint_path.is_file():
                return False
            j, t = journal_path.read_bytes(), checkpoint_path.read_bytes()
            if hashlib.sha256(j).hexdigest() != journal_digest or hashlib.sha256(t).digest() != terminal_digest:
                return False
            if (json.loads(crypt('backup-decrypt', j, journal_key)) != record
                    or json.loads(crypt('backup-decrypt', t, checkpoint_key)) != terminal):
                return False
            # Fixed-format generated hex digests and integer count only.
            # The conflict flag is exclusively a test of the database guard.
            jhash = '0' * 64 if conflict else journal_digest
            base_hash, thash, count = digest.hex(), terminal_digest.hex(), terminal['count']
            result = maintenance(f"""BEGIN;
INSERT INTO recovery_fixture.export_ack(singleton,base_sha256,journal_sha256,terminal_sha256,entry_count)
SELECT true,'{base_hash}','{jhash}','{thash}',{count}
WHERE (SELECT count(*) FROM recovery_fixture.receipt_outbox) = {count}
ON CONFLICT (singleton) DO NOTHING;
SELECT EXISTS (SELECT 1 FROM recovery_fixture.export_ack
 WHERE singleton AND base_sha256='{base_hash}' AND journal_sha256='{jhash}'
 AND terminal_sha256='{thash}' AND entry_count={count})
 AND (SELECT count(*) FROM recovery_fixture.receipt_outbox) = {count};
{'ROLLBACK' if rollback else 'COMMIT'};""")
            return result == 't'

        if acknowledge(Path(tmp) / 'absent-journal', Path(tmp) / 'absent-terminal') or ack_count() != '0':
            raise RuntimeError('Unpublished bundle acknowledged')
        journal, checkpoint = verify_publication(
            Path(tmp), journal_bytes, terminal_bytes, work, env)
        if maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '2':
            raise RuntimeError('Publication retries altered the authoritative outbox')
        print('PASS: encrypted journal bundle publication survives worker exits before and after atomic rename; exact retry and conflict refusal verified', flush=True)

        corrupt = Path(tmp) / 'corrupt-ack.encrypted'
        corrupt.write_bytes(journal_bytes[:-1])
        if acknowledge(corrupt, checkpoint) or ack_count() != '0':
            raise RuntimeError('Corrupt bundle acknowledged')
        if not acknowledge(journal, checkpoint, rollback=True) or ack_count() != '0':
            raise RuntimeError('Rolled-back acknowledgement persisted')
        # A committed bundle may be retried after loss of the success response.
        if not acknowledge(journal, checkpoint) or ack_count() != '1':
            raise RuntimeError('Verified bundle acknowledgement failed')
        run('stop', 'postgres')
        run('up', '-d', '--wait', 'postgres', timeout=300)
        if ack_count() != '1' or not acknowledge(journal, checkpoint) or acknowledge(journal, checkpoint, conflict=True):
            raise RuntimeError('Acknowledgement persistence, retry or conflict refusal failed')
        if ack_count() != '1' or maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '2':
            raise RuntimeError('Acknowledgement changed source retention state')
        print('PASS: verified journal acknowledgement rejects absent/corrupt evidence, survives source restart, supports exact retry and refuses conflicting acknowledgement without deleting outbox', flush=True)
        del journal_bytes, terminal_bytes
        del evidence, raw, events, record, terminal
        print('PASS: two committed post-backup denials and independent terminal checkpoint captured', flush=True)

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

            # The restored base has both late devices active. Verify the
            # terminal commitment and all entry scopes before any SQL replay.
            targets = json.loads(restored("""SELECT jsonb_agg(jsonb_build_object(
 'issuer',b.issuer,'subject',b.subject,'sid',b.provider_session_id,
 'session',s.id,'account',s.account_id,'org',s.organization_id)
 ORDER BY b.provider_session_id)::text
 FROM control.customer_session_bindings b JOIN control.customer_sessions s
 ON s.id=b.session_id AND s.account_id=b.account_id
 WHERE b.issuer=:'issuer' AND b.subject=:'subject'
 AND b.provider_session_id IN (:'sid' || '-post-backup-1', :'sid' || '-post-backup-2');"""))
            if [r['session'] for r in targets] != late_sessions:
                raise RuntimeError('Restored post-backup target mismatch')

            def read_journal(path, terminal_path):
                if not path.is_file() or not terminal_path.is_file():
                    raise ValueError('Missing journal or checkpoint')
                terminal_bytes = terminal_path.read_bytes()
                if hashlib.sha256(terminal_bytes).digest() != terminal_digest:
                    raise ValueError('Unexpected terminal checkpoint')
                terminal = json.loads(crypt('backup-decrypt', terminal_bytes, checkpoint_key))
                record = json.loads(crypt('backup-decrypt', path.read_bytes(), journal_key))
                if (not isinstance(record, dict) or set(record) != {'backup_sha256', 'entries'}
                        or record['backup_sha256'] != digest.hex()
                        or terminal['backup_sha256'] != digest.hex()
                        or not isinstance(record['entries'], list)
                        or len(record['entries']) != terminal['count']
                        or len(record['entries']) != len(targets)
                        or hashlib.sha256(canonical(record)).hexdigest() != terminal['journal_sha256']):
                    raise ValueError('Post-backup journal completeness mismatch')
                receipts = []
                for i, (entry, target) in enumerate(zip(record['entries'], targets), 1):
                    if (not isinstance(entry, dict) or set(entry) != {'sequence', 'receipt'}
                            or type(entry['sequence']) is not int or entry['sequence'] != i):
                        raise ValueError('Post-backup journal sequence mismatch')
                    receipt = entry['receipt']
                    if (not isinstance(receipt, dict) or set(receipt) != set(target) | {'event'}
                            or any(receipt[k] != v for k, v in target.items())
                            or not isinstance(receipt['event'], str)
                            or not re.fullmatch(r'[0-9a-f]{32}', receipt['event'])):
                        raise ValueError('Post-backup receipt scope mismatch')
                    receipts.append(receipt)
                if len({r['event'] for r in receipts}) != len(receipts):
                    raise ValueError('Duplicate journal event')
                return receipts

            def replay_receipts(receipts):
                # The two verified entries are applied in a single transaction.
                # A false result must cause rollback, not a partial commit.
                return restored("""BEGIN;
SET LOCAL ROLE platform_logout_runtime;
SELECT control.apply_provider_logout_event(:'issuer',:'subject',:'sid' || '-post-backup-1',:'event1') AS first_ok \\gset
\\if :first_ok
SELECT control.apply_provider_logout_event(:'issuer',:'subject',:'sid' || '-post-backup-2',:'event2') AS second_ok \\gset
\\if :second_ok
COMMIT;
SELECT true;
\\else
ROLLBACK;
SELECT false;
\\endif
\\else
ROLLBACK;
SELECT false;
\\endif
""", '-v', 'event1=' + receipts[0]['event'], '-v', 'event2=' + receipts[1]['event'])

            def apply_journal(path, terminal_path=checkpoint):
                return replay_receipts(read_journal(path, terminal_path))

            valid = read_journal(journal, checkpoint)
            # Directly exercise transaction rollback with a conflicting second
            # receipt, using an event ID already bound to another base session.
            conflict = dict(valid[1], event=expected['provider_logout_receipts'][0]['event_id'])
            if replay_receipts([valid[0], conflict]) != 'f':
                raise RuntimeError('Conflicting second receipt did not reject replay')
            if json.loads(restored(snapshot_query())) != expected:
                raise RuntimeError('Conflicting second receipt did not roll back first receipt')
            print('PASS: conflicting second replay rolls back the first committed operation within the recovery transaction', flush=True)
            wrong = Path(tmp) / 'wrong.encrypted'
            wrong_checkpoint = Path(tmp) / 'wrong-terminal.encrypted'
            prefix = journal_record(valid[:1])
            wrong_checkpoint.write_bytes(crypt('backup-encrypt', canonical({
                'backup_sha256': digest.hex(), 'count': 1,
                'journal_sha256': hashlib.sha256(canonical(prefix)).hexdigest()}), checkpoint_key))
            variants = [
                dict(journal_record(valid), backup_sha256='0' * 64),
                journal_record([dict(valid[0], org=other_org), valid[1]]),
                prefix, journal_record(valid[1:]), journal_record(valid[::-1]),
                journal_record([valid[0], valid[0]]),
                {'backup_sha256': digest.hex(), 'entries': [
                    {'sequence': 1, 'receipt': valid[0]}, {'sequence': 3, 'receipt': valid[1]}]},
            ]
            for record in variants:
                wrong.write_bytes(encode_journal(record))
                try:
                    apply_journal(wrong)
                except ValueError:
                    pass
                else:
                    raise RuntimeError('Invalid journal was accepted')
            wrong.write_bytes(encode_journal(prefix))
            for path, terminal_path in (
                (wrong, wrong_checkpoint),
                (journal, Path(tmp) / 'missing-terminal.encrypted'),
                (Path(tmp) / 'missing.encrypted', checkpoint),
            ):
                try:
                    apply_journal(path, terminal_path)
                except ValueError:
                    pass
                else:
                    raise RuntimeError('Missing or stale checkpoint evidence accepted')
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
                    any(before_sessions[k]['revoked_at'] is not None or after_sessions[k]['revoked_at'] is None for k in late_sessions) or
                    any(after_sessions[k] != v for k, v in before_sessions.items() if k not in late_sessions)):
                raise RuntimeError('Post-backup replay affected unrelated sessions')
            for table in ('session_lifecycle_audit', 'provider_session_logout_barriers', 'provider_logout_receipts'):
                if len(after[table]) != len(expected[table]) + 2 or any(row not in after[table] for row in expected[table]):
                    raise RuntimeError('Post-backup replay audit or receipt mismatch')
            if restored("""BEGIN;
SET LOCAL ROLE platform_session_writer;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-post-backup-1',:'org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-post-backup-2',:'org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-restore-other',:'org') IS NOT NULL;
ROLLBACK;""").splitlines() != ['t', 't', 't']:
                raise RuntimeError('Post-backup denial or unaffected device failed')
            if restored("""SELECT
 has_database_privilege('platform_runtime',current_database(),'CONNECT'),
 has_database_privilege('platform_migrator',current_database(),'CONNECT'),
 has_database_privilege('platform_logout_runtime',current_database(),'CONNECT');""") != 'f|f|f':
                raise RuntimeError('Post-backup reconciliation lost quarantine')
            print('PASS: two post-backup denials recovered atomically after source loss; missing, truncated, reordered, duplicate and stale checkpoint evidence rejected; replay idempotent, unrelated device active, quarantine preserved', flush=True)
        finally:
            recovery('down', '-v', '--remove-orphans')
            print('PASS: independent recovery environment removed', flush=True)
),
 journal_sha256 text NOT NULL CHECK (journal_sha256 ~ '^[0-9a-f]{64}
CREATE FUNCTION recovery_fixture.capture_receipt() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 BEGIN
  INSERT INTO recovery_fixture.receipt_outbox(issuer,subject,provider_session_id,event_id)
  VALUES (NEW.issuer,NEW.subject,NEW.provider_session_id,NEW.event_id);
  RETURN NEW;
 END;
 $fn$;
REVOKE ALL ON FUNCTION recovery_fixture.capture_receipt() FROM PUBLIC;
CREATE TRIGGER fixture_receipt_outbox AFTER INSERT ON control.provider_logout_receipts
 FOR EACH ROW EXECUTE FUNCTION recovery_fixture.capture_receipt();
COMMIT;""")
        if maintenance("""SELECT
 has_schema_privilege('platform_runtime','recovery_fixture','USAGE'),
 has_table_privilege('platform_runtime','recovery_fixture.receipt_outbox','SELECT'),
 has_table_privilege('platform_logout_runtime','recovery_fixture.receipt_outbox','INSERT'),
 has_function_privilege('platform_logout_runtime','recovery_fixture.capture_receipt()','EXECUTE');""") != 'f|f|f|f':
            raise RuntimeError('Fixture outbox privileges not isolated')

        events = [uuid.uuid4().hex for _ in range(2)]

        def receipt_statement(n):
            return ("SELECT control.apply_provider_logout_event(:'issuer',:'subject',"
                    ":'sid' || '-post-backup-" + str(n) + "','" + events[n - 1] + "');")

        # Prove a rolled-back denial never appears as exportable evidence.
        if sql('BEGIN;\n' + receipt_statement(1) + '\nROLLBACK;') != 't':
            raise RuntimeError('Rolled-back receipt test failed')
        if (maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '0'
                or json.loads(sql(snapshot_query())) != expected):
            raise RuntimeError('Rolled-back denial escaped into outbox or source state')

        for n in (1, 2):
            if sql(receipt_statement(n)) != 't' or sql(receipt_statement(n)) != 't':
                raise RuntimeError('Post-backup receipt commit or exact retry failed')
        if maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '2':
            raise RuntimeError('Committed receipt capture or exact retry failed')

        # Simulate exporter downtime: stop the source before exporting a
        # journal, restart with the same volume, then read the durable outbox.
        run('stop', 'postgres')
        run('up', '-d', '--wait', 'postgres', timeout=300)
        if maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '2':
            raise RuntimeError('Committed outbox lost on source restart')
        raw = maintenance("""SELECT jsonb_agg(jsonb_build_object(
 'issuer',r.issuer,'subject',r.subject,'sid',r.provider_session_id,
 'event',r.event_id,'session',s.id,'account',s.account_id,'org',s.organization_id)
 ORDER BY r.provider_session_id)::text
 FROM recovery_fixture.receipt_outbox r
 JOIN control.provider_logout_receipts p
 ON p.issuer=r.issuer AND p.event_id=r.event_id AND p.subject=r.subject
 AND p.provider_session_id=r.provider_session_id
 JOIN control.customer_session_bindings b ON b.issuer=r.issuer AND b.subject=r.subject AND b.provider_session_id=r.provider_session_id
 JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=b.account_id
 WHERE s.revoked_at IS NOT NULL;""")
        evidence = json.loads(raw)
        if ([r['event'] for r in evidence] != events or
                [r['session'] for r in evidence] != late_sessions):
            raise RuntimeError('Post-backup committed evidence mismatch')
        print('PASS: transactional outbox captures committed receipts once, excludes rolled-back events, and survives source restart before export', flush=True)
        journal_key = secrets.token_hex(32)
        checkpoint_key = secrets.token_hex(32)

        def canonical(value):
            return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()

        def encode_journal(record):
            return crypt('backup-encrypt', canonical(record), journal_key)

        def journal_record(receipts):
            return {'backup_sha256': digest.hex(), 'entries': [
                {'sequence': i, 'receipt': receipt}
                for i, receipt in enumerate(receipts, 1)]}

        record = journal_record(evidence)
        terminal = {'backup_sha256': digest.hex(), 'count': len(record['entries']),
                    'journal_sha256': hashlib.sha256(canonical(record)).hexdigest()}
        journal, checkpoint = verify_publication(
            Path(tmp), encode_journal(record),
            crypt('backup-encrypt', canonical(terminal), checkpoint_key), work, env)
        if maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '2':
            raise RuntimeError('Publication retries altered the authoritative outbox')
        print('PASS: encrypted journal bundle publication survives worker exits before and after atomic rename; exact retry and conflict refusal verified', flush=True)
        # Pin the terminal ciphertext digest in test memory. A valid older
        # checkpoint cannot replace the expected terminal checkpoint here.
        terminal_digest = hashlib.sha256(checkpoint.read_bytes()).digest()
        del evidence, raw, events, record, terminal
        print('PASS: two committed post-backup denials and independent terminal checkpoint captured', flush=True)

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

            # The restored base has both late devices active. Verify the
            # terminal commitment and all entry scopes before any SQL replay.
            targets = json.loads(restored("""SELECT jsonb_agg(jsonb_build_object(
 'issuer',b.issuer,'subject',b.subject,'sid',b.provider_session_id,
 'session',s.id,'account',s.account_id,'org',s.organization_id)
 ORDER BY b.provider_session_id)::text
 FROM control.customer_session_bindings b JOIN control.customer_sessions s
 ON s.id=b.session_id AND s.account_id=b.account_id
 WHERE b.issuer=:'issuer' AND b.subject=:'subject'
 AND b.provider_session_id IN (:'sid' || '-post-backup-1', :'sid' || '-post-backup-2');"""))
            if [r['session'] for r in targets] != late_sessions:
                raise RuntimeError('Restored post-backup target mismatch')

            def read_journal(path, terminal_path):
                if not path.is_file() or not terminal_path.is_file():
                    raise ValueError('Missing journal or checkpoint')
                terminal_bytes = terminal_path.read_bytes()
                if hashlib.sha256(terminal_bytes).digest() != terminal_digest:
                    raise ValueError('Unexpected terminal checkpoint')
                terminal = json.loads(crypt('backup-decrypt', terminal_bytes, checkpoint_key))
                record = json.loads(crypt('backup-decrypt', path.read_bytes(), journal_key))
                if (not isinstance(record, dict) or set(record) != {'backup_sha256', 'entries'}
                        or record['backup_sha256'] != digest.hex()
                        or terminal['backup_sha256'] != digest.hex()
                        or not isinstance(record['entries'], list)
                        or len(record['entries']) != terminal['count']
                        or len(record['entries']) != len(targets)
                        or hashlib.sha256(canonical(record)).hexdigest() != terminal['journal_sha256']):
                    raise ValueError('Post-backup journal completeness mismatch')
                receipts = []
                for i, (entry, target) in enumerate(zip(record['entries'], targets), 1):
                    if (not isinstance(entry, dict) or set(entry) != {'sequence', 'receipt'}
                            or type(entry['sequence']) is not int or entry['sequence'] != i):
                        raise ValueError('Post-backup journal sequence mismatch')
                    receipt = entry['receipt']
                    if (not isinstance(receipt, dict) or set(receipt) != set(target) | {'event'}
                            or any(receipt[k] != v for k, v in target.items())
                            or not isinstance(receipt['event'], str)
                            or not re.fullmatch(r'[0-9a-f]{32}', receipt['event'])):
                        raise ValueError('Post-backup receipt scope mismatch')
                    receipts.append(receipt)
                if len({r['event'] for r in receipts}) != len(receipts):
                    raise ValueError('Duplicate journal event')
                return receipts

            def replay_receipts(receipts):
                # The two verified entries are applied in a single transaction.
                # A false result must cause rollback, not a partial commit.
                return restored("""BEGIN;
SET LOCAL ROLE platform_logout_runtime;
SELECT control.apply_provider_logout_event(:'issuer',:'subject',:'sid' || '-post-backup-1',:'event1') AS first_ok \\gset
\\if :first_ok
SELECT control.apply_provider_logout_event(:'issuer',:'subject',:'sid' || '-post-backup-2',:'event2') AS second_ok \\gset
\\if :second_ok
COMMIT;
SELECT true;
\\else
ROLLBACK;
SELECT false;
\\endif
\\else
ROLLBACK;
SELECT false;
\\endif
""", '-v', 'event1=' + receipts[0]['event'], '-v', 'event2=' + receipts[1]['event'])

            def apply_journal(path, terminal_path=checkpoint):
                return replay_receipts(read_journal(path, terminal_path))

            valid = read_journal(journal, checkpoint)
            # Directly exercise transaction rollback with a conflicting second
            # receipt, using an event ID already bound to another base session.
            conflict = dict(valid[1], event=expected['provider_logout_receipts'][0]['event_id'])
            if replay_receipts([valid[0], conflict]) != 'f':
                raise RuntimeError('Conflicting second receipt did not reject replay')
            if json.loads(restored(snapshot_query())) != expected:
                raise RuntimeError('Conflicting second receipt did not roll back first receipt')
            print('PASS: conflicting second replay rolls back the first committed operation within the recovery transaction', flush=True)
            wrong = Path(tmp) / 'wrong.encrypted'
            wrong_checkpoint = Path(tmp) / 'wrong-terminal.encrypted'
            prefix = journal_record(valid[:1])
            wrong_checkpoint.write_bytes(crypt('backup-encrypt', canonical({
                'backup_sha256': digest.hex(), 'count': 1,
                'journal_sha256': hashlib.sha256(canonical(prefix)).hexdigest()}), checkpoint_key))
            variants = [
                dict(journal_record(valid), backup_sha256='0' * 64),
                journal_record([dict(valid[0], org=other_org), valid[1]]),
                prefix, journal_record(valid[1:]), journal_record(valid[::-1]),
                journal_record([valid[0], valid[0]]),
                {'backup_sha256': digest.hex(), 'entries': [
                    {'sequence': 1, 'receipt': valid[0]}, {'sequence': 3, 'receipt': valid[1]}]},
            ]
            for record in variants:
                wrong.write_bytes(encode_journal(record))
                try:
                    apply_journal(wrong)
                except ValueError:
                    pass
                else:
                    raise RuntimeError('Invalid journal was accepted')
            wrong.write_bytes(encode_journal(prefix))
            for path, terminal_path in (
                (wrong, wrong_checkpoint),
                (journal, Path(tmp) / 'missing-terminal.encrypted'),
                (Path(tmp) / 'missing.encrypted', checkpoint),
            ):
                try:
                    apply_journal(path, terminal_path)
                except ValueError:
                    pass
                else:
                    raise RuntimeError('Missing or stale checkpoint evidence accepted')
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
                    any(before_sessions[k]['revoked_at'] is not None or after_sessions[k]['revoked_at'] is None for k in late_sessions) or
                    any(after_sessions[k] != v for k, v in before_sessions.items() if k not in late_sessions)):
                raise RuntimeError('Post-backup replay affected unrelated sessions')
            for table in ('session_lifecycle_audit', 'provider_session_logout_barriers', 'provider_logout_receipts'):
                if len(after[table]) != len(expected[table]) + 2 or any(row not in after[table] for row in expected[table]):
                    raise RuntimeError('Post-backup replay audit or receipt mismatch')
            if restored("""BEGIN;
SET LOCAL ROLE platform_session_writer;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-post-backup-1',:'org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-post-backup-2',:'org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-restore-other',:'org') IS NOT NULL;
ROLLBACK;""").splitlines() != ['t', 't', 't']:
                raise RuntimeError('Post-backup denial or unaffected device failed')
            if restored("""SELECT
 has_database_privilege('platform_runtime',current_database(),'CONNECT'),
 has_database_privilege('platform_migrator',current_database(),'CONNECT'),
 has_database_privilege('platform_logout_runtime',current_database(),'CONNECT');""") != 'f|f|f':
                raise RuntimeError('Post-backup reconciliation lost quarantine')
            print('PASS: two post-backup denials recovered atomically after source loss; missing, truncated, reordered, duplicate and stale checkpoint evidence rejected; replay idempotent, unrelated device active, quarantine preserved', flush=True)
        finally:
            recovery('down', '-v', '--remove-orphans')
            print('PASS: independent recovery environment removed', flush=True)
),
 terminal_sha256 text NOT NULL CHECK (terminal_sha256 ~ '^[0-9a-f]{64}
CREATE FUNCTION recovery_fixture.capture_receipt() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 BEGIN
  INSERT INTO recovery_fixture.receipt_outbox(issuer,subject,provider_session_id,event_id)
  VALUES (NEW.issuer,NEW.subject,NEW.provider_session_id,NEW.event_id);
  RETURN NEW;
 END;
 $fn$;
REVOKE ALL ON FUNCTION recovery_fixture.capture_receipt() FROM PUBLIC;
CREATE TRIGGER fixture_receipt_outbox AFTER INSERT ON control.provider_logout_receipts
 FOR EACH ROW EXECUTE FUNCTION recovery_fixture.capture_receipt();
COMMIT;""")
        if maintenance("""SELECT
 has_schema_privilege('platform_runtime','recovery_fixture','USAGE'),
 has_table_privilege('platform_runtime','recovery_fixture.receipt_outbox','SELECT'),
 has_table_privilege('platform_logout_runtime','recovery_fixture.receipt_outbox','INSERT'),
 has_function_privilege('platform_logout_runtime','recovery_fixture.capture_receipt()','EXECUTE');""") != 'f|f|f|f':
            raise RuntimeError('Fixture outbox privileges not isolated')

        events = [uuid.uuid4().hex for _ in range(2)]

        def receipt_statement(n):
            return ("SELECT control.apply_provider_logout_event(:'issuer',:'subject',"
                    ":'sid' || '-post-backup-" + str(n) + "','" + events[n - 1] + "');")

        # Prove a rolled-back denial never appears as exportable evidence.
        if sql('BEGIN;\n' + receipt_statement(1) + '\nROLLBACK;') != 't':
            raise RuntimeError('Rolled-back receipt test failed')
        if (maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '0'
                or json.loads(sql(snapshot_query())) != expected):
            raise RuntimeError('Rolled-back denial escaped into outbox or source state')

        for n in (1, 2):
            if sql(receipt_statement(n)) != 't' or sql(receipt_statement(n)) != 't':
                raise RuntimeError('Post-backup receipt commit or exact retry failed')
        if maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '2':
            raise RuntimeError('Committed receipt capture or exact retry failed')

        # Simulate exporter downtime: stop the source before exporting a
        # journal, restart with the same volume, then read the durable outbox.
        run('stop', 'postgres')
        run('up', '-d', '--wait', 'postgres', timeout=300)
        if maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '2':
            raise RuntimeError('Committed outbox lost on source restart')
        raw = maintenance("""SELECT jsonb_agg(jsonb_build_object(
 'issuer',r.issuer,'subject',r.subject,'sid',r.provider_session_id,
 'event',r.event_id,'session',s.id,'account',s.account_id,'org',s.organization_id)
 ORDER BY r.provider_session_id)::text
 FROM recovery_fixture.receipt_outbox r
 JOIN control.provider_logout_receipts p
 ON p.issuer=r.issuer AND p.event_id=r.event_id AND p.subject=r.subject
 AND p.provider_session_id=r.provider_session_id
 JOIN control.customer_session_bindings b ON b.issuer=r.issuer AND b.subject=r.subject AND b.provider_session_id=r.provider_session_id
 JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=b.account_id
 WHERE s.revoked_at IS NOT NULL;""")
        evidence = json.loads(raw)
        if ([r['event'] for r in evidence] != events or
                [r['session'] for r in evidence] != late_sessions):
            raise RuntimeError('Post-backup committed evidence mismatch')
        print('PASS: transactional outbox captures committed receipts once, excludes rolled-back events, and survives source restart before export', flush=True)
        journal_key = secrets.token_hex(32)
        checkpoint_key = secrets.token_hex(32)

        def canonical(value):
            return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()

        def encode_journal(record):
            return crypt('backup-encrypt', canonical(record), journal_key)

        def journal_record(receipts):
            return {'backup_sha256': digest.hex(), 'entries': [
                {'sequence': i, 'receipt': receipt}
                for i, receipt in enumerate(receipts, 1)]}

        record = journal_record(evidence)
        terminal = {'backup_sha256': digest.hex(), 'count': len(record['entries']),
                    'journal_sha256': hashlib.sha256(canonical(record)).hexdigest()}
        journal, checkpoint = verify_publication(
            Path(tmp), encode_journal(record),
            crypt('backup-encrypt', canonical(terminal), checkpoint_key), work, env)
        if maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '2':
            raise RuntimeError('Publication retries altered the authoritative outbox')
        print('PASS: encrypted journal bundle publication survives worker exits before and after atomic rename; exact retry and conflict refusal verified', flush=True)
        # Pin the terminal ciphertext digest in test memory. A valid older
        # checkpoint cannot replace the expected terminal checkpoint here.
        terminal_digest = hashlib.sha256(checkpoint.read_bytes()).digest()
        del evidence, raw, events, record, terminal
        print('PASS: two committed post-backup denials and independent terminal checkpoint captured', flush=True)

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

            # The restored base has both late devices active. Verify the
            # terminal commitment and all entry scopes before any SQL replay.
            targets = json.loads(restored("""SELECT jsonb_agg(jsonb_build_object(
 'issuer',b.issuer,'subject',b.subject,'sid',b.provider_session_id,
 'session',s.id,'account',s.account_id,'org',s.organization_id)
 ORDER BY b.provider_session_id)::text
 FROM control.customer_session_bindings b JOIN control.customer_sessions s
 ON s.id=b.session_id AND s.account_id=b.account_id
 WHERE b.issuer=:'issuer' AND b.subject=:'subject'
 AND b.provider_session_id IN (:'sid' || '-post-backup-1', :'sid' || '-post-backup-2');"""))
            if [r['session'] for r in targets] != late_sessions:
                raise RuntimeError('Restored post-backup target mismatch')

            def read_journal(path, terminal_path):
                if not path.is_file() or not terminal_path.is_file():
                    raise ValueError('Missing journal or checkpoint')
                terminal_bytes = terminal_path.read_bytes()
                if hashlib.sha256(terminal_bytes).digest() != terminal_digest:
                    raise ValueError('Unexpected terminal checkpoint')
                terminal = json.loads(crypt('backup-decrypt', terminal_bytes, checkpoint_key))
                record = json.loads(crypt('backup-decrypt', path.read_bytes(), journal_key))
                if (not isinstance(record, dict) or set(record) != {'backup_sha256', 'entries'}
                        or record['backup_sha256'] != digest.hex()
                        or terminal['backup_sha256'] != digest.hex()
                        or not isinstance(record['entries'], list)
                        or len(record['entries']) != terminal['count']
                        or len(record['entries']) != len(targets)
                        or hashlib.sha256(canonical(record)).hexdigest() != terminal['journal_sha256']):
                    raise ValueError('Post-backup journal completeness mismatch')
                receipts = []
                for i, (entry, target) in enumerate(zip(record['entries'], targets), 1):
                    if (not isinstance(entry, dict) or set(entry) != {'sequence', 'receipt'}
                            or type(entry['sequence']) is not int or entry['sequence'] != i):
                        raise ValueError('Post-backup journal sequence mismatch')
                    receipt = entry['receipt']
                    if (not isinstance(receipt, dict) or set(receipt) != set(target) | {'event'}
                            or any(receipt[k] != v for k, v in target.items())
                            or not isinstance(receipt['event'], str)
                            or not re.fullmatch(r'[0-9a-f]{32}', receipt['event'])):
                        raise ValueError('Post-backup receipt scope mismatch')
                    receipts.append(receipt)
                if len({r['event'] for r in receipts}) != len(receipts):
                    raise ValueError('Duplicate journal event')
                return receipts

            def replay_receipts(receipts):
                # The two verified entries are applied in a single transaction.
                # A false result must cause rollback, not a partial commit.
                return restored("""BEGIN;
SET LOCAL ROLE platform_logout_runtime;
SELECT control.apply_provider_logout_event(:'issuer',:'subject',:'sid' || '-post-backup-1',:'event1') AS first_ok \\gset
\\if :first_ok
SELECT control.apply_provider_logout_event(:'issuer',:'subject',:'sid' || '-post-backup-2',:'event2') AS second_ok \\gset
\\if :second_ok
COMMIT;
SELECT true;
\\else
ROLLBACK;
SELECT false;
\\endif
\\else
ROLLBACK;
SELECT false;
\\endif
""", '-v', 'event1=' + receipts[0]['event'], '-v', 'event2=' + receipts[1]['event'])

            def apply_journal(path, terminal_path=checkpoint):
                return replay_receipts(read_journal(path, terminal_path))

            valid = read_journal(journal, checkpoint)
            # Directly exercise transaction rollback with a conflicting second
            # receipt, using an event ID already bound to another base session.
            conflict = dict(valid[1], event=expected['provider_logout_receipts'][0]['event_id'])
            if replay_receipts([valid[0], conflict]) != 'f':
                raise RuntimeError('Conflicting second receipt did not reject replay')
            if json.loads(restored(snapshot_query())) != expected:
                raise RuntimeError('Conflicting second receipt did not roll back first receipt')
            print('PASS: conflicting second replay rolls back the first committed operation within the recovery transaction', flush=True)
            wrong = Path(tmp) / 'wrong.encrypted'
            wrong_checkpoint = Path(tmp) / 'wrong-terminal.encrypted'
            prefix = journal_record(valid[:1])
            wrong_checkpoint.write_bytes(crypt('backup-encrypt', canonical({
                'backup_sha256': digest.hex(), 'count': 1,
                'journal_sha256': hashlib.sha256(canonical(prefix)).hexdigest()}), checkpoint_key))
            variants = [
                dict(journal_record(valid), backup_sha256='0' * 64),
                journal_record([dict(valid[0], org=other_org), valid[1]]),
                prefix, journal_record(valid[1:]), journal_record(valid[::-1]),
                journal_record([valid[0], valid[0]]),
                {'backup_sha256': digest.hex(), 'entries': [
                    {'sequence': 1, 'receipt': valid[0]}, {'sequence': 3, 'receipt': valid[1]}]},
            ]
            for record in variants:
                wrong.write_bytes(encode_journal(record))
                try:
                    apply_journal(wrong)
                except ValueError:
                    pass
                else:
                    raise RuntimeError('Invalid journal was accepted')
            wrong.write_bytes(encode_journal(prefix))
            for path, terminal_path in (
                (wrong, wrong_checkpoint),
                (journal, Path(tmp) / 'missing-terminal.encrypted'),
                (Path(tmp) / 'missing.encrypted', checkpoint),
            ):
                try:
                    apply_journal(path, terminal_path)
                except ValueError:
                    pass
                else:
                    raise RuntimeError('Missing or stale checkpoint evidence accepted')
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
                    any(before_sessions[k]['revoked_at'] is not None or after_sessions[k]['revoked_at'] is None for k in late_sessions) or
                    any(after_sessions[k] != v for k, v in before_sessions.items() if k not in late_sessions)):
                raise RuntimeError('Post-backup replay affected unrelated sessions')
            for table in ('session_lifecycle_audit', 'provider_session_logout_barriers', 'provider_logout_receipts'):
                if len(after[table]) != len(expected[table]) + 2 or any(row not in after[table] for row in expected[table]):
                    raise RuntimeError('Post-backup replay audit or receipt mismatch')
            if restored("""BEGIN;
SET LOCAL ROLE platform_session_writer;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-post-backup-1',:'org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-post-backup-2',:'org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-restore-other',:'org') IS NOT NULL;
ROLLBACK;""").splitlines() != ['t', 't', 't']:
                raise RuntimeError('Post-backup denial or unaffected device failed')
            if restored("""SELECT
 has_database_privilege('platform_runtime',current_database(),'CONNECT'),
 has_database_privilege('platform_migrator',current_database(),'CONNECT'),
 has_database_privilege('platform_logout_runtime',current_database(),'CONNECT');""") != 'f|f|f':
                raise RuntimeError('Post-backup reconciliation lost quarantine')
            print('PASS: two post-backup denials recovered atomically after source loss; missing, truncated, reordered, duplicate and stale checkpoint evidence rejected; replay idempotent, unrelated device active, quarantine preserved', flush=True)
        finally:
            recovery('down', '-v', '--remove-orphans')
            print('PASS: independent recovery environment removed', flush=True)
),
 entry_count integer NOT NULL CHECK (entry_count > 0)
);
REVOKE ALL ON TABLE recovery_fixture.export_ack FROM PUBLIC;
CREATE FUNCTION recovery_fixture.capture_receipt() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 BEGIN
  INSERT INTO recovery_fixture.receipt_outbox(issuer,subject,provider_session_id,event_id)
  VALUES (NEW.issuer,NEW.subject,NEW.provider_session_id,NEW.event_id);
  RETURN NEW;
 END;
 $fn$;
REVOKE ALL ON FUNCTION recovery_fixture.capture_receipt() FROM PUBLIC;
CREATE TRIGGER fixture_receipt_outbox AFTER INSERT ON control.provider_logout_receipts
 FOR EACH ROW EXECUTE FUNCTION recovery_fixture.capture_receipt();
COMMIT;""")
        if maintenance("""SELECT
 has_schema_privilege('platform_runtime','recovery_fixture','USAGE'),
 has_table_privilege('platform_runtime','recovery_fixture.receipt_outbox','SELECT'),
 has_table_privilege('platform_logout_runtime','recovery_fixture.receipt_outbox','INSERT'),
 has_function_privilege('platform_logout_runtime','recovery_fixture.capture_receipt()','EXECUTE');""") != 'f|f|f|f':
            raise RuntimeError('Fixture outbox privileges not isolated')

        events = [uuid.uuid4().hex for _ in range(2)]

        def receipt_statement(n):
            return ("SELECT control.apply_provider_logout_event(:'issuer',:'subject',"
                    ":'sid' || '-post-backup-" + str(n) + "','" + events[n - 1] + "');")

        # Prove a rolled-back denial never appears as exportable evidence.
        if sql('BEGIN;\n' + receipt_statement(1) + '\nROLLBACK;') != 't':
            raise RuntimeError('Rolled-back receipt test failed')
        if (maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '0'
                or json.loads(sql(snapshot_query())) != expected):
            raise RuntimeError('Rolled-back denial escaped into outbox or source state')

        for n in (1, 2):
            if sql(receipt_statement(n)) != 't' or sql(receipt_statement(n)) != 't':
                raise RuntimeError('Post-backup receipt commit or exact retry failed')
        if maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '2':
            raise RuntimeError('Committed receipt capture or exact retry failed')

        # Simulate exporter downtime: stop the source before exporting a
        # journal, restart with the same volume, then read the durable outbox.
        run('stop', 'postgres')
        run('up', '-d', '--wait', 'postgres', timeout=300)
        if maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '2':
            raise RuntimeError('Committed outbox lost on source restart')
        raw = maintenance("""SELECT jsonb_agg(jsonb_build_object(
 'issuer',r.issuer,'subject',r.subject,'sid',r.provider_session_id,
 'event',r.event_id,'session',s.id,'account',s.account_id,'org',s.organization_id)
 ORDER BY r.provider_session_id)::text
 FROM recovery_fixture.receipt_outbox r
 JOIN control.provider_logout_receipts p
 ON p.issuer=r.issuer AND p.event_id=r.event_id AND p.subject=r.subject
 AND p.provider_session_id=r.provider_session_id
 JOIN control.customer_session_bindings b ON b.issuer=r.issuer AND b.subject=r.subject AND b.provider_session_id=r.provider_session_id
 JOIN control.customer_sessions s ON s.id=b.session_id AND s.account_id=b.account_id
 WHERE s.revoked_at IS NOT NULL;""")
        evidence = json.loads(raw)
        if ([r['event'] for r in evidence] != events or
                [r['session'] for r in evidence] != late_sessions):
            raise RuntimeError('Post-backup committed evidence mismatch')
        print('PASS: transactional outbox captures committed receipts once, excludes rolled-back events, and survives source restart before export', flush=True)
        journal_key = secrets.token_hex(32)
        checkpoint_key = secrets.token_hex(32)

        def canonical(value):
            return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()

        def encode_journal(record):
            return crypt('backup-encrypt', canonical(record), journal_key)

        def journal_record(receipts):
            return {'backup_sha256': digest.hex(), 'entries': [
                {'sequence': i, 'receipt': receipt}
                for i, receipt in enumerate(receipts, 1)]}

        record = journal_record(evidence)
        terminal = {'backup_sha256': digest.hex(), 'count': len(record['entries']),
                    'journal_sha256': hashlib.sha256(canonical(record)).hexdigest()}
        journal, checkpoint = verify_publication(
            Path(tmp), encode_journal(record),
            crypt('backup-encrypt', canonical(terminal), checkpoint_key), work, env)
        if maintenance('SELECT count(*) FROM recovery_fixture.receipt_outbox;') != '2':
            raise RuntimeError('Publication retries altered the authoritative outbox')
        print('PASS: encrypted journal bundle publication survives worker exits before and after atomic rename; exact retry and conflict refusal verified', flush=True)
        # Pin the terminal ciphertext digest in test memory. A valid older
        # checkpoint cannot replace the expected terminal checkpoint here.
        terminal_digest = hashlib.sha256(checkpoint.read_bytes()).digest()
        del evidence, raw, events, record, terminal
        print('PASS: two committed post-backup denials and independent terminal checkpoint captured', flush=True)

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

            # The restored base has both late devices active. Verify the
            # terminal commitment and all entry scopes before any SQL replay.
            targets = json.loads(restored("""SELECT jsonb_agg(jsonb_build_object(
 'issuer',b.issuer,'subject',b.subject,'sid',b.provider_session_id,
 'session',s.id,'account',s.account_id,'org',s.organization_id)
 ORDER BY b.provider_session_id)::text
 FROM control.customer_session_bindings b JOIN control.customer_sessions s
 ON s.id=b.session_id AND s.account_id=b.account_id
 WHERE b.issuer=:'issuer' AND b.subject=:'subject'
 AND b.provider_session_id IN (:'sid' || '-post-backup-1', :'sid' || '-post-backup-2');"""))
            if [r['session'] for r in targets] != late_sessions:
                raise RuntimeError('Restored post-backup target mismatch')

            def read_journal(path, terminal_path):
                if not path.is_file() or not terminal_path.is_file():
                    raise ValueError('Missing journal or checkpoint')
                terminal_bytes = terminal_path.read_bytes()
                if hashlib.sha256(terminal_bytes).digest() != terminal_digest:
                    raise ValueError('Unexpected terminal checkpoint')
                terminal = json.loads(crypt('backup-decrypt', terminal_bytes, checkpoint_key))
                record = json.loads(crypt('backup-decrypt', path.read_bytes(), journal_key))
                if (not isinstance(record, dict) or set(record) != {'backup_sha256', 'entries'}
                        or record['backup_sha256'] != digest.hex()
                        or terminal['backup_sha256'] != digest.hex()
                        or not isinstance(record['entries'], list)
                        or len(record['entries']) != terminal['count']
                        or len(record['entries']) != len(targets)
                        or hashlib.sha256(canonical(record)).hexdigest() != terminal['journal_sha256']):
                    raise ValueError('Post-backup journal completeness mismatch')
                receipts = []
                for i, (entry, target) in enumerate(zip(record['entries'], targets), 1):
                    if (not isinstance(entry, dict) or set(entry) != {'sequence', 'receipt'}
                            or type(entry['sequence']) is not int or entry['sequence'] != i):
                        raise ValueError('Post-backup journal sequence mismatch')
                    receipt = entry['receipt']
                    if (not isinstance(receipt, dict) or set(receipt) != set(target) | {'event'}
                            or any(receipt[k] != v for k, v in target.items())
                            or not isinstance(receipt['event'], str)
                            or not re.fullmatch(r'[0-9a-f]{32}', receipt['event'])):
                        raise ValueError('Post-backup receipt scope mismatch')
                    receipts.append(receipt)
                if len({r['event'] for r in receipts}) != len(receipts):
                    raise ValueError('Duplicate journal event')
                return receipts

            def replay_receipts(receipts):
                # The two verified entries are applied in a single transaction.
                # A false result must cause rollback, not a partial commit.
                return restored("""BEGIN;
SET LOCAL ROLE platform_logout_runtime;
SELECT control.apply_provider_logout_event(:'issuer',:'subject',:'sid' || '-post-backup-1',:'event1') AS first_ok \\gset
\\if :first_ok
SELECT control.apply_provider_logout_event(:'issuer',:'subject',:'sid' || '-post-backup-2',:'event2') AS second_ok \\gset
\\if :second_ok
COMMIT;
SELECT true;
\\else
ROLLBACK;
SELECT false;
\\endif
\\else
ROLLBACK;
SELECT false;
\\endif
""", '-v', 'event1=' + receipts[0]['event'], '-v', 'event2=' + receipts[1]['event'])

            def apply_journal(path, terminal_path=checkpoint):
                return replay_receipts(read_journal(path, terminal_path))

            valid = read_journal(journal, checkpoint)
            # Directly exercise transaction rollback with a conflicting second
            # receipt, using an event ID already bound to another base session.
            conflict = dict(valid[1], event=expected['provider_logout_receipts'][0]['event_id'])
            if replay_receipts([valid[0], conflict]) != 'f':
                raise RuntimeError('Conflicting second receipt did not reject replay')
            if json.loads(restored(snapshot_query())) != expected:
                raise RuntimeError('Conflicting second receipt did not roll back first receipt')
            print('PASS: conflicting second replay rolls back the first committed operation within the recovery transaction', flush=True)
            wrong = Path(tmp) / 'wrong.encrypted'
            wrong_checkpoint = Path(tmp) / 'wrong-terminal.encrypted'
            prefix = journal_record(valid[:1])
            wrong_checkpoint.write_bytes(crypt('backup-encrypt', canonical({
                'backup_sha256': digest.hex(), 'count': 1,
                'journal_sha256': hashlib.sha256(canonical(prefix)).hexdigest()}), checkpoint_key))
            variants = [
                dict(journal_record(valid), backup_sha256='0' * 64),
                journal_record([dict(valid[0], org=other_org), valid[1]]),
                prefix, journal_record(valid[1:]), journal_record(valid[::-1]),
                journal_record([valid[0], valid[0]]),
                {'backup_sha256': digest.hex(), 'entries': [
                    {'sequence': 1, 'receipt': valid[0]}, {'sequence': 3, 'receipt': valid[1]}]},
            ]
            for record in variants:
                wrong.write_bytes(encode_journal(record))
                try:
                    apply_journal(wrong)
                except ValueError:
                    pass
                else:
                    raise RuntimeError('Invalid journal was accepted')
            wrong.write_bytes(encode_journal(prefix))
            for path, terminal_path in (
                (wrong, wrong_checkpoint),
                (journal, Path(tmp) / 'missing-terminal.encrypted'),
                (Path(tmp) / 'missing.encrypted', checkpoint),
            ):
                try:
                    apply_journal(path, terminal_path)
                except ValueError:
                    pass
                else:
                    raise RuntimeError('Missing or stale checkpoint evidence accepted')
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
                    any(before_sessions[k]['revoked_at'] is not None or after_sessions[k]['revoked_at'] is None for k in late_sessions) or
                    any(after_sessions[k] != v for k, v in before_sessions.items() if k not in late_sessions)):
                raise RuntimeError('Post-backup replay affected unrelated sessions')
            for table in ('session_lifecycle_audit', 'provider_session_logout_barriers', 'provider_logout_receipts'):
                if len(after[table]) != len(expected[table]) + 2 or any(row not in after[table] for row in expected[table]):
                    raise RuntimeError('Post-backup replay audit or receipt mismatch')
            if restored("""BEGIN;
SET LOCAL ROLE platform_session_writer;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-post-backup-1',:'org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-post-backup-2',:'org') IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-restore-other',:'org') IS NOT NULL;
ROLLBACK;""").splitlines() != ['t', 't', 't']:
                raise RuntimeError('Post-backup denial or unaffected device failed')
            if restored("""SELECT
 has_database_privilege('platform_runtime',current_database(),'CONNECT'),
 has_database_privilege('platform_migrator',current_database(),'CONNECT'),
 has_database_privilege('platform_logout_runtime',current_database(),'CONNECT');""") != 'f|f|f':
                raise RuntimeError('Post-backup reconciliation lost quarantine')
            print('PASS: two post-backup denials recovered atomically after source loss; missing, truncated, reordered, duplicate and stale checkpoint evidence rejected; replay idempotent, unrelated device active, quarantine preserved', flush=True)
        finally:
            recovery('down', '-v', '--remove-orphans')
            print('PASS: independent recovery environment removed', flush=True)
