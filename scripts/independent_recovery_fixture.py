"""Recover synthetic committed security state on a new PostgreSQL cluster.

Only called after the disposable live logout and restore tests. The original
Compose project and volume are removed before the recovery cluster is created.
No operational backup job or permission to serve restored data is provided.
"""
from contextlib import contextmanager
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
    'provider_session_logout_barriers', 'provider_logout_receipts', 'approved_enrollments', 'enrollment_approver_grants', 'enrollment_activator_grants', 'provider_enrollment_reservations', 'credential_setup_authorizations', 'initial_credential_writes', 'recipient_handoff_challenges', 'enrollment_handoff_verifier_grants', 'independent_handoff_attestations', 'recipient_password_setups', 'provider_enablements', 'verified_target_logins', 'account_manager_grants', 'account_management_audit', 'provider_suspension_reconciliation', 'platform_administrator_grants', 'platform_administrator_sessions', 'platform_administrator_session_audit', 'platform_administrator_logout_receipts', 'platform_administrator_logout_barriers', 'platform_administrator_session_management_audit', 'platform_administrator_revocation_reconciliation', 'identity_security_contacts', 'platform_recovery_operator_grants', 'identity_recovery_cases', 'identity_security_audit', 'identity_security_notifications', 'expired_enablement_reconciliation', 'abandoned_reservation_observations', 'initial_security_contact_candidates', 'initial_security_contact_challenges', 'initial_contact_approver_grants', 'provider_security_event_receipts', 'provider_event_gap_quarantines', 'owner_provider_mfa_observations', 'enrollment_recipient_channels',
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


ACTIVATION_WORKER = r"""
import fcntl
import hashlib
import os
from pathlib import Path
import sys
import tempfile

root = Path(sys.argv[1])
fault = sys.argv[2]
expected = sys.argv[3]
payload = sys.stdin.buffer.read()
active = root / 'active.encrypted'

def sync_directory():
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)

# All cooperative writers serialize the compare-and-swap and replacement
# on a stable lock inode, never on the active file that gets replaced.
with (root / 'activation.lock').open('a+b') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    current = active.read_bytes() if active.exists() else None
    if current == payload:
        sync_directory()
        print('activated')
        sys.exit(0)
    actual = hashlib.sha256(current).hexdigest() if current is not None else 'absent'
    if actual != expected:
        sys.exit(83)
    fd, name = tempfile.mkstemp(prefix='activation-', suffix='.encrypted', dir=root)
    with os.fdopen(fd, 'wb') as file:
        file.write(payload)
        file.flush()
        os.fsync(file.fileno())
    if fault == 'before-replace':
        os._exit(81)
    os.replace(name, active)
    sync_directory()
    if fault == 'after-replace':
        os._exit(82)
print('activated')
"""


def verify_activation(root, initial, candidate, competing, cwd, env):
    """Cooperative POSIX writers with compare-and-swap and real worker exits."""
    root.mkdir(mode=0o700)
    active = root / 'active.encrypted'

    def args(fault, expected):
        return [sys.executable, '-c', ACTIVATION_WORKER, str(root), fault, expected]

    def verify(result, code):
        if (result.returncode != code or result.stderr
                or result.stdout.strip() != (b'activated' if code == 0 else b'')):
            raise RuntimeError('Unexpected key activation worker result')

    def activate(payload, fault, code, expected):
        result = subprocess.run(
            args(fault, expected), input=payload, capture_output=True,
            cwd=cwd, env=env, timeout=30)
        verify(result, code)

    initial_hash = hashlib.sha256(initial).hexdigest()
    activate(initial, 'none', 0, 'absent')
    if active.read_bytes() != initial:
        raise RuntimeError('Initial activation record mismatch')
    activate(candidate, 'before-replace', 81, initial_hash)
    if active.read_bytes() != initial:
        raise RuntimeError('Interrupted activation replaced previous generation')
    activate(candidate, 'after-replace', 82, initial_hash)
    if active.read_bytes() != candidate:
        raise RuntimeError('Committed activation missing after worker exit')
    activate(candidate, 'none', 0, initial_hash)
    activate(initial, 'none', 83, 'absent')
    activate(competing, 'none', 83, initial_hash)
    if active.read_bytes() != candidate:
        raise RuntimeError('Activation retry or stale writer changed committed record')

    # Race two independently authenticated competing records against the same
    # predecessor in a separate disposable directory. Exactly one can win.
    race = root / 'race'
    race.mkdir(mode=0o700)
    race_active = race / 'active.encrypted'
    race_active.write_bytes(initial)
    processes = []
    try:
        for payload in (candidate, competing):
            p = subprocess.Popen(
                [sys.executable, '-c', ACTIVATION_WORKER, str(race), 'none', initial_hash],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                cwd=cwd, env=env)
            processes.append(p)
            p.stdin.write(payload)
            p.stdin.close()
            p.stdin = None
        codes = []
        for p in processes:
            out, err = p.communicate(timeout=30)
            if p.returncode not in (0, 83):
                raise RuntimeError('Unexpected concurrent activation status')
            verify(subprocess.CompletedProcess(p.args, p.returncode, out, err), p.returncode)
            codes.append(p.returncode)
        if sorted(codes) != [0, 83]:
            raise RuntimeError('Concurrent activation did not select exactly one winner')
        winner = (candidate, competing)[codes.index(0)]
        if race_active.read_bytes() != winner:
            raise RuntimeError('Concurrent activation winner mismatch')
    finally:
        for p in processes:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=10)
    # The lock implements expected-predecessor CAS, not authority to
    # authenticate or advance a generation. The parent validates/pins records.
    return active


@contextmanager
def archive_volume(work, env, key_archive=False):
    """Separate disposable Docker volume, never attached to the source DB."""
    name = ('livekeyarchive' if key_archive else 'livearchive') + uuid.uuid4().hex[:12]
    files = (('keys.encrypted', 'keys-rotated.encrypted', 'active.encrypted') if key_archive else
             ('committed.encrypted', 'post-backup.encrypted', 'terminal.encrypted'))

    def docker(*args, data=None, expect=0):
        result = subprocess.run(
            ['docker', *args], input=data, capture_output=True,
            cwd=work, env=env, timeout=90)
        if result.returncode != expect:
            raise RuntimeError('Independent archive fixture command failed: ' + args[0])
        return result.stdout

    def transfer(filename, data=None):
        if filename not in files:
            raise ValueError('Unexpected fixture archive filename')
        mount = 'type=volume,source=' + name + ',target=/archive'
        if data is None:
            return docker('run', '--rm', '--network', 'none', '--read-only',
                          '--mount', mount + ',readonly', '--entrypoint', 'sh',
                          'postgres:17.12', '-ec', 'cat "/archive/$1"', 'sh', filename)
        docker('run', '--rm', '-i', '--network', 'none', '--read-only',
               '--mount', mount, '--entrypoint', 'sh', 'postgres:17.12',
               '-ec', 'umask 077; set -C; cat > "/archive/$1"; sync',
               'sh', filename, data=data)

    docker('volume', 'create', '--label', 'platform.fixture=independent-archive', name)
    try:
        yield transfer
    finally:
        docker('volume', 'rm', name)


def verify_independent_recovery(run, sql, prefix, work, env, issuer, subject, sid, org, other_org, root, auth):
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
 :'issuer', :'subject', :'sid' || '-post-backup-' || n, :'org',to_timestamp(:'auth'::double precision))::text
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

    def crypt(mode, data, secret=None, reject=False):
        if secret is None:
            secret = key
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

    # A separate key archive contains only authenticated wrapped fixture keys.
    # The wrapping key remains in trusted test memory, never on either volume.
    wrapping_key = secrets.token_hex(32)
    with (tempfile.TemporaryDirectory(prefix='control-recovery-') as tmp,
          archive_volume(work, env) as archive,
          archive_volume(work, env, key_archive=True) as key_archive):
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
 base_sha256 text NOT NULL CHECK (base_sha256 ~ '^[0-9a-f]{64}$'),
 journal_sha256 text NOT NULL CHECK (journal_sha256 ~ '^[0-9a-f]{64}$'),
 terminal_sha256 text NOT NULL CHECK (terminal_sha256 ~ '^[0-9a-f]{64}$'),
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
        # Copy only encrypted data to an independently named Docker volume.
        # Every write/read uses a separate short-lived network-disabled container.
        archive_files = {'committed.encrypted': backup,
                         'post-backup.encrypted': journal, 'terminal.encrypted': checkpoint}
        archive_digests = {}
        for filename, path in archive_files.items():
            ciphertext = path.read_bytes()
            archive_digests[filename] = hashlib.sha256(ciphertext).digest()
            archive(filename, ciphertext)
            if hashlib.sha256(archive(filename)).digest() != archive_digests[filename]:
                raise RuntimeError('Independent archive readback mismatch')
        # Bind the three data keys to this exact backup, journal and terminal.
        # Archive only wrapped ciphertext, never plaintext key material.
        key_record = {'version': 1, 'backup_sha256': digest.hex(),
                      'archive_sha256': {n: h.hex() for n, h in archive_digests.items()},
                      'keys': {'backup': key, 'journal': journal_key, 'terminal': checkpoint_key}}
        wrapped = crypt('backup-encrypt', canonical(key_record), wrapping_key)
        wrapped_digest = hashlib.sha256(wrapped).digest()
        key_archive('keys.encrypted', wrapped)
        if hashlib.sha256(key_archive('keys.encrypted')).digest() != wrapped_digest:
            raise RuntimeError('Wrapped key archive readback mismatch')
        # Rewrap the same data keys under a new generation without changing
        # any archived backup bytes. Retain the old envelope for a stale-version
        # rejection test, not as an accepted recovery option.
        next_wrapping_key = secrets.token_hex(32)
        rotated_record = dict(key_record, version=2)
        rotated = crypt('backup-encrypt', canonical(rotated_record), next_wrapping_key)
        rotated_digest = hashlib.sha256(rotated).digest()
        key_archive('keys-rotated.encrypted', rotated)
        if hashlib.sha256(key_archive('keys-rotated.encrypted')).digest() != rotated_digest:
            raise RuntimeError('Rotated key archive readback mismatch')
        if json.loads(crypt('backup-decrypt', rotated, next_wrapping_key)) != rotated_record:
            raise RuntimeError('Rotated key archive authentication mismatch')
        crypt('backup-decrypt', rotated, wrapping_key, reject=True)
        crypt('backup-decrypt', wrapped, next_wrapping_key, reject=True)
        for filename, expected_digest in archive_digests.items():
            if hashlib.sha256(archive(filename)).digest() != expected_digest:
                raise RuntimeError('Wrapping key rotation changed archived data')
        # The activation authority is independent of both wrapping keys.
        # It authenticates the selected generation and exact wrapped envelope.
        activation_key = secrets.token_hex(32)
        initial_activation = crypt('backup-encrypt', canonical({
            'generation': 1, 'wrapped_sha256': wrapped_digest.hex(),
            'backup_sha256': digest.hex()}), activation_key)
        next_activation_record = {'generation': 2, 'wrapped_sha256': rotated_digest.hex(),
                                  'backup_sha256': digest.hex()}
        next_activation = crypt('backup-encrypt', canonical(next_activation_record), activation_key)
        # A different authenticated record with the same logical generation
        # and a competing envelope digest exercises lost-update protection.
        competing_activation = crypt('backup-encrypt', canonical(dict(
            next_activation_record, wrapped_sha256=secrets.token_hex(32))), activation_key)
        active = verify_activation(Path(tmp) / 'activation', initial_activation,
                                   next_activation, competing_activation, work, env)
        del competing_activation
        print('PASS: concurrent generation activation compare-and-swap selects one winner and rejects stale predecessors', flush=True)
        if json.loads(crypt('backup-decrypt', active.read_bytes(), activation_key)) != next_activation_record:
            raise RuntimeError('Active generation authentication mismatch')
        activation_digest = hashlib.sha256(active.read_bytes()).digest()
        key_archive('active.encrypted', active.read_bytes())
        if hashlib.sha256(key_archive('active.encrypted')).digest() != activation_digest:
            raise RuntimeError('Activation archive readback mismatch')
        del next_activation, next_activation_record
        print('PASS: atomic generation activation preserves old record before replace and new record after worker exit; exact retry verified', flush=True)
        wrapped_digest = rotated_digest
        wrapping_key = next_wrapping_key
        del next_wrapping_key, rotated_record, rotated, rotated_digest
        print('PASS: wrapping key rotated without changing archived ciphertext; retired key cannot decrypt new envelope', flush=True)
        # Remove active data-key references; the crypt helper has no captured
        # default key. This is logical reference removal, not memory erasure.
        del key_record, wrapped, key, journal_key, checkpoint_key
        del ciphertext, journal_bytes, terminal_bytes
        del evidence, raw, events, record, terminal
        print('PASS: independent wrapped data-key archive created and active key references removed', flush=True)
        # Remove every local encrypted copy, including failed publication staging
        # files. The archive volume is now the sole retained ciphertext source.
        for path in Path(tmp).rglob('*.encrypted'):
            path.unlink()
        if any(Path(tmp).rglob('*.encrypted')):
            raise RuntimeError('Local encrypted fixture copy survived cleanup')
        print('PASS: encrypted backup and journal copied to distinct archive volume and local copies removed', flush=True)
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
        # Retrieve through fresh read-only archive containers only after source
        # deletion. Keep prior authenticated recovery gates on retrieved files.
        for filename, path in archive_files.items():
            ciphertext = archive(filename)
            if hashlib.sha256(ciphertext).digest() != archive_digests[filename]:
                raise RuntimeError('Independent archive changed after source loss')
            path.write_bytes(ciphertext)
        del ciphertext
        print('PASS: fresh archive readers recovered exact encrypted files after source volume loss', flush=True)
        # Explicitly deny recovery without the wrapping key, with a different
        # wrapping key, or with modified/truncated wrapped key ciphertext.
        def read_activation(candidate):
            if hashlib.sha256(candidate).digest() != activation_digest:
                raise ValueError('Unexpected active generation record')
            record = json.loads(crypt('backup-decrypt', candidate, activation_key))
            if record != {'generation': 2, 'wrapped_sha256': wrapped_digest.hex(),
                          'backup_sha256': digest.hex()}:
                raise ValueError('Activation scope mismatch')
            return record

        activated = key_archive('active.encrypted')
        tampered_activation = bytearray(activated)
        tampered_activation[-1] ^= 1
        crypt('backup-decrypt', bytes(tampered_activation), activation_key, reject=True)
        for invalid in (b'', initial_activation, bytes(tampered_activation)):
            try:
                read_activation(invalid)
            except ValueError:
                pass
            else:
                raise RuntimeError('Missing, stale or altered activation accepted')
        selected = read_activation(activated)
        stale = key_archive('keys.encrypted')
        wrapped = key_archive('keys-rotated.encrypted')
        if hashlib.sha256(wrapped).hexdigest() != selected['wrapped_sha256']:
            raise RuntimeError('Selected wrapped envelope does not match activation')
        del selected, activated, tampered_activation, initial_activation, activation_key
        print('PASS: archived active generation recovered after source loss; missing, stale and altered activation refused', flush=True)
        crypt('backup-decrypt', stale, wrapping_key, reject=True)
        crypt('backup-decrypt', wrapped, '', reject=True)
        crypt('backup-decrypt', wrapped, secrets.token_hex(32), reject=True)
        crypt('backup-decrypt', wrapped[:-1], wrapping_key, reject=True)
        altered = bytearray(wrapped)
        altered[-1] ^= 1
        crypt('backup-decrypt', bytes(altered), wrapping_key, reject=True)

        def unwrap(candidate):
            if hashlib.sha256(candidate).digest() != wrapped_digest:
                raise ValueError('Unexpected wrapped key archive')
            decoded = json.loads(crypt('backup-decrypt', candidate, wrapping_key))
            if (not isinstance(decoded, dict)
                    or set(decoded) != {'version', 'backup_sha256', 'archive_sha256', 'keys'}
                    or type(decoded['version']) is not int or decoded['version'] != 2
                    or decoded['backup_sha256'] != digest.hex()
                    or decoded['archive_sha256'] != {n: h.hex() for n, h in archive_digests.items()}
                    or not isinstance(decoded['keys'], dict)
                    or set(decoded['keys']) != {'backup', 'journal', 'terminal'}
                    or any(not isinstance(v, str) or not re.fullmatch(r'[0-9a-f]{64}', v)
                           for v in decoded['keys'].values())
                    or len(set(decoded['keys'].values())) != 3):
                raise ValueError('Wrapped key scope or format mismatch')
            return decoded['keys']

        # A previously valid archived envelope must not be accepted after
        # rotation, even when it still exists on the key archive volume.
        for invalid in (b'', bytes(altered), stale):
            try:
                unwrap(invalid)
            except ValueError:
                pass
            else:
                raise RuntimeError('Missing or altered wrapped key archive accepted')
        keys = unwrap(wrapped)
        key, journal_key, checkpoint_key = keys['backup'], keys['journal'], keys['terminal']
        del keys, wrapped, altered, stale, wrapping_key
        # Separation of purpose: no key may decrypt the other two files.
        encrypted_files = [(backup, key), (journal, journal_key), (checkpoint, checkpoint_key)]
        for path, correct in encrypted_files:
            for _, wrong in encrypted_files:
                if wrong != correct:
                    crypt('backup-decrypt', path.read_bytes(), wrong, reject=True)
        del encrypted_files, correct, wrong
        print('PASS: rotated wrapped keys recovered after source loss; stale generation, missing, wrong and tampered key material rejected; cross-purpose decryption denied', flush=True)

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
                '-v', 'org=' + org, '-v', 'other_org=' + other_org, '-v', 'auth=' + str(auth), *values, input_text=statement)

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
REVOKE CONNECT ON DATABASE security_recovery_fixture FROM platform_runtime,platform_logout_runtime,platform_migrator,platform_enrollment_writer;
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
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid',:'org',to_timestamp(:'auth'::double precision)) IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-restore-admin',:'org',to_timestamp(:'auth'::double precision)) IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject' || '-restore-suspension',:'sid' || '-suspend-1',:'other_org',to_timestamp(:'auth'::double precision)) IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject' || '-restore-suspension',:'sid' || '-suspend-2',:'other_org',to_timestamp(:'auth'::double precision)) IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject' || '-restore-suspension',:'sid' || '-new',:'other_org',to_timestamp(:'auth'::double precision)) IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-restore-other',:'org',to_timestamp(:'auth'::double precision)) IS NOT NULL;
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
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-post-backup-1',:'org',to_timestamp(:'auth'::double precision)) IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-post-backup-2',:'org',to_timestamp(:'auth'::double precision)) IS NULL;
SELECT control.issue_customer_session(:'issuer',:'subject',:'sid' || '-restore-other',:'org',to_timestamp(:'auth'::double precision)) IS NOT NULL;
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
