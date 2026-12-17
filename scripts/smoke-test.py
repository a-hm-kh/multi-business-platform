#!/usr/bin/env python3
"""Integration checks against a disposable local Compose stack. Stops its database briefly.
Never run on a production/customer environment. Does not remove volumes.
"""
import json
from pathlib import Path
import subprocess
import time
import urllib.error
import urllib.request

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
