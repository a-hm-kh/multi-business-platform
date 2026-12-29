#!/usr/bin/env python3
"""Integration checks against a disposable local Compose stack. Stops its database briefly.
Never run on a production/customer environment. Does not remove volumes.
"""
import json
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from session_logout_checks import verify_logout_barrier

ROOT = Path(__file__).resolve().parents[1]
BASE = 'http://127.0.0.1:5080'


def compose(*args, check=True):
    return subprocess.run(['docker', 'compose', *args], cwd=ROOT, check=check,
                          capture_output=True, text=True, timeout=180)


def get(path):
    try:
        response = urllib.request.urlopen(BASE + path, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, json.loads(response.read()), response.headers


def wait_status(path, status, value, timeout=90):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            actual, body, headers = get(path)
            last = (actual, body)
            if last == (status, {'status': value}):
                assert headers.get('Cache-Control') == 'no-store'
                return
        except (OSError, ValueError) as error:
            last = type(error).__name__
        time.sleep(2)
    raise AssertionError(f'{path}: expected {status}/{value}; last={last}')


def runtime_sql(sql, database='platform_control'):
    # The secret is expanded inside the database container and never printed.
    return compose('exec', '-T', 'postgres', 'sh', '-ec',
                   'export PGPASSWORD="$PLATFORM_RUNTIME_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_runtime -d "$1" -v ON_ERROR_STOP=1 -v VERBOSITY=verbose -Atc "$2"',
                   'sh', database, sql, check=False)


def identity_registry_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=2")
    assert result.returncode == 0 and result.stdout.strip() == 'identity_registry'
    for table in ('identity_accounts', 'organization_memberships', 'customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Expected disposable empty identity registry'
        result = runtime_sql(f'DELETE FROM control.{table} WHERE false')
        assert result.returncode != 0 and '42501' in result.stderr, 'Runtime identity write unexpectedly permitted'

    # Feed the checked-in rollback-only fixture through stdin; no secret is printed.
    fixture = (ROOT / 'database/platform/tests/identity_registry.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$PLATFORM_MIGRATOR_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_migrator -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Identity constraint fixture failed: ' + result.stderr
    for table in ('identity_accounts', 'organization_memberships', 'customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Fixture was not rolled back'
    print('PASS: identity registry constraints, runtime read-only access and rollback')


def external_identity_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=3")
    assert result.returncode == 0 and result.stdout.strip() == 'external_identities'
    result = runtime_sql("DELETE FROM control.external_identities WHERE false")
    assert result.returncode != 0 and '42501' in result.stderr, 'Runtime external identity write unexpectedly permitted'
    fixture = (ROOT / 'database/platform/tests/external_identities.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$PLATFORM_MIGRATOR_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_migrator -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'External identity fixture failed: ' + result.stderr
    result = runtime_sql('SELECT count(*) FROM control.external_identities')
    assert result.returncode == 0 and result.stdout.strip() == '0', 'Fixture was not rolled back'
    print('PASS: external identity constraints, exact matching, read-only access and rollback')


def session_binding_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=4")
    assert result.returncode == 0 and result.stdout.strip() == 'customer_session_bindings'
    result = runtime_sql('DELETE FROM control.customer_session_bindings WHERE false')
    assert result.returncode != 0 and '42501' in result.stderr, 'Runtime binding write unexpectedly permitted'

    tables = ('organizations', 'identity_accounts', 'organization_memberships', 'external_identities',
              'customer_sessions', 'customer_session_bindings')
    for table in tables:
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Session probe requires an empty disposable registry'

    def fixture(name):
        sql = (ROOT / 'database/platform/tests' / name).read_text(encoding='utf-8')
        result = subprocess.run(
            ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
             'export PGPASSWORD="$PLATFORM_MIGRATOR_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_migrator -d platform_control -v ON_ERROR_STOP=1'],
            cwd=ROOT, input=sql, capture_output=True, text=True, timeout=90)
        if result.returncode:
            raise RuntimeError('Session fixture failed: ' + name + '\\n' + result.stderr)

    with tempfile.TemporaryDirectory(prefix='sessionprobe-') as tmp:
        output = Path(tmp) / 'publish'
        result = subprocess.run(['dotnet', 'publish', str(ROOT / 'tests/Platform.SessionBinding.Probe'),
                                 '-c', 'Release', '-o', str(output)],
                                cwd=ROOT, capture_output=True, text=True, timeout=180)
        assert result.returncode == 0, 'Session probe build failed: ' + result.stdout + result.stderr
        # The fixture seed is one transaction. If it fails, do not delete any data.
        fixture('session_binding_seed.sql')
        try:
            # One-off container using only the ordinary read-only runtime role.
            # No host DB port or test endpoint in the actual API is necessary.
            result = compose('run', '--rm', '-T', '--no-deps', '--volume',
                             str(output) + ':/probe:ro', '--entrypoint', 'dotnet',
                             'api', '/probe/Platform.SessionBinding.Probe.dll', check=False)
            if result.returncode:
                raise RuntimeError('Session resolver integration probe failed: ' + result.stderr[-2500:])
            for marker in ('PASS: actual EF/PostgreSQL external account resolver',
                           'PASS: actual EF/PostgreSQL session resolution'):
                assert marker in result.stdout, 'Missing session probe evidence'
            print(result.stdout.strip())
        finally:
            fixture('session_binding_cleanup.sql')
    for table in tables:
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Session fixture cleanup failed'
    print('PASS: session binding constraints, runtime write denial and fixture cleanup')


def session_lifecycle_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=5")
    assert result.returncode == 0 and result.stdout.strip() == 'session_lifecycle'
    for table in ('organizations', 'identity_accounts', 'customer_sessions', 'customer_session_bindings'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Lifecycle probe requires empty disposable registry'
    fixture = (ROOT / 'database/platform/tests/session_lifecycle.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Session lifecycle fixture failed: ' + result.stderr
    for table in ('organizations', 'identity_accounts', 'customer_sessions', 'customer_session_bindings'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Lifecycle fixture rollback failed'
    print('PASS: atomic session issue/revoke, idempotency, audit, scoped privileges and rollback')


def organization_account_policy_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=7")
    assert result.returncode == 0 and result.stdout.strip() == 'organization_owned_accounts'
    fixture = (ROOT / 'database/platform/tests/organization_account_policy.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$PLATFORM_MIGRATOR_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_migrator -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Organization account policy fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','organization_memberships','external_identities','customer_sessions','customer_session_bindings'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Account policy fixture rollback failed'
    print('PASS: independent immutable account scope, uniform original-authentication deadline, multi-device suspension, other account unaffected and audit')


def provider_logout_receipt_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=9")
    assert result.returncode == 0 and result.stdout.strip() == 'provider_logout_receipts'
    fixture = (ROOT / 'database/platform/tests/provider_logout_receipts.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Logout receipt fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','customer_sessions','customer_session_bindings'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Logout receipt fixture rollback failed'
    print('PASS: durable logout replay receipts, exact retry, conflict denial, targeted revocation, audit and rollback')
    print('PASS: synthetic receipt history removal preserves denial barriers, revoked sessions and audit; replay safe in rollback fixture')


def approved_enrollment_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=10")
    assert result.returncode == 0 and result.stdout.strip() == 'approved_enrollment'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=11")
    assert result.returncode == 0 and result.stdout.strip() == 'bound_enrollment_approval'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=12")
    assert result.returncode == 0 and result.stdout.strip() == 'session_bound_enrollment_approval'
    result = runtime_sql('SELECT count(*) FROM control.approved_enrollments')
    assert result.returncode != 0 and '42501' in result.stderr, 'Runtime enrollment audit access unexpectedly permitted'
    fixture = (ROOT / 'database/platform/tests/approved_enrollment.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Enrollment fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','organization_memberships','external_identities','customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Enrollment fixture rollback failed'
    print('PASS: approved enrollment staging, exact retry, organization isolation, expiry/cancellation, inactive session denial and scoped privileges')
    print('PASS: durable enrollment target binding, unbound legacy approval denial and active scoped approver grant enforcement')
    print('PASS: current approver session binding, revoked session refusal, original approval/cancellation session audit and legacy denial')


def controlled_activation_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=13")
    assert result.returncode == 0 and result.stdout.strip() == 'controlled_enrollment_activation'
    result = runtime_sql('SELECT count(*) FROM control.enrollment_activator_grants')
    assert result.returncode != 0 and '42501' in result.stderr, 'Runtime activation grant access unexpectedly permitted'
    fixture = (ROOT / 'database/platform/tests/controlled_enrollment_activation.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Activation fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','organization_memberships','external_identities','customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Activation fixture rollback failed'
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_activation_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0', 'Activation fixture role survived rollback'
    print('PASS: controlled atomic first activation, independent grant, original session audit, exact retry, no revival and scoped privileges')


def provider_reservation_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=14")
    assert result.returncode == 0 and result.stdout.strip() == 'provider_enrollment_reservations'
    result = runtime_sql('SELECT count(*) FROM control.provider_enrollment_reservations')
    assert result.returncode != 0 and '42501' in result.stderr, 'Runtime reservation access unexpectedly permitted'
    fixture = (ROOT / 'database/platform/tests/provider_enrollment_reservations.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Reservation fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','organization_memberships','external_identities','customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Reservation fixture rollback failed'
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_reservation_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0', 'Reservation fixture role survived rollback'
    print('PASS: durable provider reservation and atomic subject binding, exact retry, no deadline extension, conflict and revoked actor denial, scoped privileges')


def provider_reservation_cancellation_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=15")
    assert result.returncode == 0 and result.stdout.strip() == 'provider_reservation_cancellation'
    fixture = (ROOT / 'database/platform/tests/provider_reservation_cancellation.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Reservation cancellation fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','organization_memberships','external_identities','customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Cancellation fixture rollback failed'
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname IN ('platform_cancel_reservation_fixture','platform_abandoned_fixture')")
    assert result.returncode == 0 and result.stdout.strip() == '0', 'Cancellation fixture role survived rollback'
    print('PASS: irreversible unbound and bound reservation cancellation, exact audit retry, expired/staged boundaries and scoped privileges')
    print('PASS: abandoned reservation observation leases, exact scope and delayed create without adoption')


def verified_provider_staging_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=16")
    assert result.returncode == 0 and result.stdout.strip() == 'verified_provider_staging'
    fixture = (ROOT / 'database/platform/tests/verified_provider_staging.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Provider staging fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','organization_memberships','external_identities','customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Provider staging fixture rollback failed'
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_provider_stage_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0', 'Cancellation fixture role survived rollback'
    print('PASS: verified disabled-account staging, exact retry, actor audit, no legacy bypass or premature activation, scoped privileges')


def credential_setup_authorization_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=17")
    assert result.returncode == 0 and result.stdout.strip() == 'credential_setup_authorization'
    fixture = (ROOT / 'database/platform/tests/credential_setup_authorization.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Credential authorization fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','organization_memberships','external_identities','customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Credential authorization fixture rollback failed'
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_credential_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0', 'Credential authorization fixture role survived rollback'
    print('PASS: single-use credential setup authorization, digest binding, expiry, replay refusal and scoped privileges')


def initial_credential_write_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=18")
    assert result.returncode == 0 and result.stdout.strip() == 'initial_credential_write'
    fixture = (ROOT / 'database/platform/tests/initial_credential_write.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Initial credential write fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','organization_memberships','external_identities','customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Initial credential write fixture rollback failed'
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_initial_write_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0', 'Initial credential write fixture role survived rollback'
    print('PASS: one-shot initial credential dispatch, exact positive observation, uncertain-write refusal and scoped privileges')


def recipient_handoff_challenge_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=19")
    assert result.returncode == 0 and result.stdout.strip() == 'recipient_handoff_challenge'
    fixture = (ROOT / 'database/platform/tests/recipient_handoff_challenge.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Recipient handoff fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','organization_memberships','external_identities','customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Recipient handoff fixture rollback failed'
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_handoff_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0', 'Recipient handoff fixture role survived rollback'
    print('PASS: single-use recipient handoff challenge, exact credential/session binding, replay refusal and scoped privileges')


def independent_handoff_attestation_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=20")
    assert result.returncode == 0 and result.stdout.strip() == 'independent_handoff_attestation'
    fixture = (ROOT / 'database/platform/tests/independent_handoff_attestation.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Independent handoff fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','organization_memberships','external_identities','customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Independent handoff fixture rollback failed'
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_independent_handoff_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0', 'Independent handoff fixture role survived rollback'
    print('PASS: distinct scoped handoff verifier, exact credential, current original session, immutable attestation and isolated privileges')


def recipient_password_setup_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=21")
    assert result.returncode == 0 and result.stdout.strip() == 'recipient_password_setup'
    fixture = (ROOT / 'database/platform/tests/recipient_password_setup.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Recipient password fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','organization_memberships','external_identities','customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Recipient password fixture rollback failed'
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_recipient_password_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0', 'Recipient password fixture role survived rollback'
    print('PASS: one-shot recipient password replacement, exact attested session and immutable observation, isolated privileges')


def provider_enablement_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=22")
    assert result.returncode == 0 and result.stdout.strip() == 'provider_enablement'
    fixture = (ROOT / 'database/platform/tests/provider_enablement.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Provider enablement fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','organization_memberships','external_identities','customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Provider enablement fixture rollback failed'
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname IN ('platform_enablement_fixture','platform_expired_enablement_fixture')")
    assert result.returncode == 0 and result.stdout.strip() == '0', 'Provider enablement fixture role survived rollback'
    print('PASS: one-shot provider enablement, explicit activation grant, exact credential and local activation denial')
    print('PASS: expired never-activated enablement scoped lease, disabled evidence and delayed-write recheck')


def verified_target_login_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=23")
    assert result.returncode == 0 and result.stdout.strip() == 'verified_target_login'
    fixture = (ROOT / 'database/platform/tests/verified_target_login.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Verified target login fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','organization_memberships','external_identities','customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Verified target login fixture rollback failed'
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_target_login_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0', 'Verified target login fixture role survived rollback'
    print('PASS: verified target login evidence, exact subject/session, freshness, logout barrier and local activation denial')


def verified_identity_operations_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=24")
    assert result.returncode == 0 and result.stdout.strip() == 'verified_local_activation'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=25")
    assert result.returncode == 0 and result.stdout.strip() == 'scoped_account_management'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=26")
    assert result.returncode == 0 and result.stdout.strip() == 'uniform_session_deadline'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=27")
    assert result.returncode == 0 and result.stdout.strip() == 'provider_suspension_reconciliation'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=28")
    assert result.returncode == 0 and result.stdout.strip() == 'account_management_authentication_binding'
    fixture = (ROOT / 'database/platform/tests/verified_identity_operations.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Verified identity operations fixture failed: ' + result.stderr
    for table in ('organizations','identity_accounts','organization_memberships','external_identities','customer_sessions'):
        result = runtime_sql(f'SELECT count(*) FROM control.{table}')
        assert result.returncode == 0 and result.stdout.strip() == '0', 'Verified identity operations fixture rollback failed'
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname IN ('platform_local_activation_fixture','platform_account_management_fixture','platform_suspension_fixture','platform_queued_suspension_fixture')")
    assert result.returncode == 0 and result.stdout.strip() == '0', 'Verified identity operations fixture role survived rollback'
    print('PASS: atomic provider-backed activation, ordinary session management, isolated scope and actor audit')
    print('PASS: durable suspension reconciliation intent, exact identity evidence and replay/privilege denial')
    print('PASS: automatic suspension claim, lease expiry and exact acknowledgement; legacy bypass denied')


def administrator_session_checks():
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=29")
    assert result.returncode == 0 and result.stdout.strip() == 'platform_administrator_sessions'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=30")
    assert result.returncode == 0 and result.stdout.strip() == 'administrator_grant_reauthentication'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=31")
    assert result.returncode == 0 and result.stdout.strip() == 'administrator_provider_logout'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=32")
    assert result.returncode == 0 and result.stdout.strip() == 'administrator_session_management'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=33")
    assert result.returncode == 0 and result.stdout.strip() == 'administrator_revocation_reconciliation'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=34")
    assert result.returncode == 0 and result.stdout.strip() == 'organization_owner_mfa'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=35")
    assert result.returncode == 0 and result.stdout.strip() == 'identity_recovery_and_notifications'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=36")
    assert result.returncode == 0 and result.stdout.strip() == 'verified_recovery_completion'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=37")
    assert result.returncode == 0 and result.stdout.strip() == 'recovery_start_boundary'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=38")
    assert result.returncode == 0 and result.stdout.strip() == 'administrator_revocation_worker'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=39")
    assert result.returncode == 0 and result.stdout.strip() == 'expired_enablement_reconciliation'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=40")
    assert result.returncode == 0 and result.stdout.strip() == 'abandoned_reservation_observation'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=41")
    assert result.returncode == 0 and result.stdout.strip() == 'recovery_dispatch_queue'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=42")
    assert result.returncode == 0 and result.stdout.strip() == 'suspension_dispatch_queue'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=43")
    assert result.returncode == 0 and result.stdout.strip() == 'initial_security_contact_proof'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=44")
    assert result.returncode == 0 and result.stdout.strip() == 'initial_contact_approval'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=45")
    assert result.returncode == 0 and result.stdout.strip() == 'provider_security_event_receipts'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=46")
    assert result.returncode == 0 and result.stdout.strip() == 'provider_event_reconciliation'
    result = runtime_sql("SELECT name FROM control.schema_migrations WHERE version=47")
    assert result.returncode == 0 and result.stdout.strip() == 'identity_integration_boundaries'
    fixture = (ROOT / 'database/platform/tests/platform_administrator_sessions.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Administrator session fixture failed: ' + result.stderr
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_admin_session_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0'
    print('PASS: independent administrative grants, immutable original-auth deadline, revocation, suspension isolation and audit')
    print('PASS: reactivated administrator requires fresh authentication; old unseen session and exact barrier denied')
    fixture = (ROOT / 'database/platform/tests/platform_administrator_logout.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Administrator logout fixture failed: ' + result.stderr
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname IN ('platform_admin_logout_fixture','platform_admin_issue_fixture')")
    assert result.returncode == 0 and result.stdout.strip() == '0'
    print('PASS: separate administrative logout receipt, pre-issuance barrier, replay denial, scoped revocation and isolation')
    fixture = (ROOT / 'database/platform/tests/platform_administrator_session_management.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Administrator management fixture failed: ' + result.stderr
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_admin_management_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0'
    print('PASS: own administrator session list, scoped device revocation, exact authentication and actor audit')
    fixture = (ROOT / 'database/platform/tests/platform_administrator_revocation_reconciliation.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Administrator reconciliation fixture failed: ' + result.stderr
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_admin_reconciliation_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0'
    print('PASS: durable administrator revocation obligation and exact signed receipt reconciliation')
    print('PASS: exact administrator reconciliation worker lease and independent absence evidence; late signed receipt preserved')
    fixture = (ROOT / 'database/platform/tests/organization_owner_mfa.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Owner MFA fixture failed: ' + result.stderr
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_owner_mfa_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0'
    print('PASS: mandatory owner MFA session issuance boundary, old session revocation and ordinary isolation')
    fixture = (ROOT / 'database/platform/tests/identity_recovery_and_notifications.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Identity recovery fixture failed: ' + result.stderr
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname IN ('platform_recovery_fixture','platform_notification_fixture','platform_recovery_start_fixture','platform_recovery_dispatch_fixture')")
    assert result.returncode == 0 and result.stdout.strip() == '0'
    print('PASS: scoped administrative recovery, credential cutoff, immutable contact, security audit and notification lease')
    print('PASS: realm-scoped automatic recovery dispatch claim, capability isolation and no uncertain redispatch')
    print('PASS: privileged recovery blocks missing MFA, completing tokens and ordinary owner issuance; fresh deadline and audit')
    fixture = (ROOT / 'database/platform/tests/initial_security_contact_proof.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Initial security contact proof fixture failed: ' + result.stderr
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_contact_proof_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0'
    print('PASS: approved initial contact challenge, delivery and confirmation bound to exact local session; expiry, replay, cross-scope and revoked MFA denial')
    fixture = (ROOT / 'database/platform/tests/initial_contact_approval.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Initial contact approval fixture failed: ' + result.stderr
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_contact_approval_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0'
    print('PASS: separate scoped contact approval, exact current administrator session, no self-approval or destination replacement')
    fixture = (ROOT / 'database/platform/tests/provider_security_event_receipts.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Provider security event fixture failed: ' + result.stderr
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_security_event_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0'
    print('PASS: atomic provider security event receipt, scoped session revocation, exact replay and durable audit/notification')
    fixture = (ROOT / 'database/platform/tests/provider_event_reconciliation.sql').read_text(encoding='utf-8')
    result = subprocess.run(
        ['docker', 'compose', 'exec', '-T', 'postgres', 'sh', '-ec',
         'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1'],
        cwd=ROOT, input=fixture, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, 'Provider event reconciliation fixture failed: ' + result.stderr
    result = runtime_sql("SELECT count(*) FROM pg_roles WHERE rolname='platform_security_gap_fixture'")
    assert result.returncode == 0 and result.stdout.strip() == '0'
    print('PASS: reported provider history gap durably quarantines exact issuer, denies old/fresh sessions and never clears on late receipt')


def main():
    wait_status('/health/live', 200, 'healthy')
    wait_status('/health/ready', 200, 'healthy')
    print('PASS: live and database-backed readiness')
    status, contract, _ = get('/openapi/v1.json')
    assert status == 200 and {'/health/live', '/health/ready'} <= set(contract['paths'])
    print('PASS: generated API contract')

    result = runtime_sql("SELECT string_agg(code, ',' ORDER BY code) FROM control.templates")
    assert result.returncode == 0 and result.stdout.strip() == 'ecommerce,pharmacy,restaurant,retail,supermarket'
    result = runtime_sql("SELECT rolsuper,rolcreatedb,rolcreaterole,rolbypassrls FROM pg_roles WHERE rolname=current_user")
    assert result.returncode == 0 and result.stdout.strip() == 'f|f|f|f'
    for query in ("BEGIN; INSERT INTO control.templates(code) VALUES ('forbidden_probe'); ROLLBACK;",
                  'BEGIN; CREATE TABLE control.forbidden_probe(id int); ROLLBACK;'):
        result = runtime_sql(query)
        assert result.returncode != 0 and '42501' in result.stderr, 'Runtime write or DDL was not denied as expected'
    result = runtime_sql('SELECT 1', database='postgres')
    assert result.returncode != 0 and ('42501' in result.stderr or 'permission denied for database' in result.stderr.lower()), 'Runtime unexpectedly accessed maintenance database'
    print('PASS: reference data and read-only least-privilege runtime')
    compose('run', '--rm', 'migrate')
    wait_status('/health/ready', 200, 'healthy')
    print('PASS: migration can be rerun')
    identity_registry_checks()
    external_identity_checks()
    session_binding_checks()
    session_lifecycle_checks()
    verify_logout_barrier(ROOT)
    organization_account_policy_checks()
    provider_logout_receipt_checks()
    approved_enrollment_checks()
    controlled_activation_checks()
    provider_reservation_checks()
    provider_reservation_cancellation_checks()
    verified_provider_staging_checks()
    credential_setup_authorization_checks()
    initial_credential_write_checks()
    recipient_handoff_challenge_checks()
    independent_handoff_attestation_checks()
    recipient_password_setup_checks()
    provider_enablement_checks()
    verified_target_login_checks()
    verified_identity_operations_checks()
    administrator_session_checks()
    try:
        compose('stop', 'postgres')
        wait_status('/health/live', 200, 'healthy')
        wait_status('/health/ready', 503, 'unhealthy')
        print('PASS: readiness fails when database stops; liveness remains available')
    finally:
        compose('start', 'postgres')
    wait_status('/health/ready', 200, 'healthy')
    print('PASS: readiness recovers after database restart')


if __name__ == '__main__':
    main()
