"""Disposable control DB for live token-to-internal-session integration tests only."""
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import uuid


@contextmanager
def control_fixture(root, issuer, subject, token):
    # Decoding here is solely to construct fixture records. The API independently
    # verifies signatures, claims, lifetime and audience before using any identity.
    part = token.split('.')[1]
    claims = json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
    if claims.get('iss') != issuer or claims.get('sub') != subject:
        raise RuntimeError('Unexpected fixture token identity')
    sid = claims.get('sid')
    if not isinstance(sid, str) or not sid or len(sid) > 512:
        raise RuntimeError('Missing fixture provider session')
    account, org, session, other_org = (str(uuid.uuid4()) for _ in range(4))
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('COMPOSE_', 'PLATFORM_'))}
    passwords = {f'PLATFORM_{role}_PASSWORD': secrets.token_hex(32)
                 for role in ('BOOTSTRAP', 'MIGRATOR', 'RUNTIME')}
    env.update(passwords)
    # This gate may only target a local Docker Engine.
    endpoint = env.get('DOCKER_HOST') if not env.get('DOCKER_CONTEXT') else None
    if not endpoint:
        result = subprocess.run(['docker', 'context', 'inspect', '--format',
                                 '{{.Endpoints.docker.Host}}'], env=env, capture_output=True,
                                text=True, timeout=15, check=True)
        endpoint = result.stdout.strip()
    if not endpoint.startswith(('unix://', 'npipe://')):
        raise RuntimeError('Use a local Docker Engine')

    with tempfile.TemporaryDirectory(prefix='livecontrol-') as tmp:
        work = Path(tmp)
        shutil.copy2(root / 'compose.yaml', work)
        shutil.copytree(root / 'database/platform/migrations', work / 'database/platform/migrations')
        shutil.copytree(root / 'infrastructure/postgres', work / 'infrastructure/postgres')
        # A randomly allocated loopback port exists only in this temporary override.
        # The regular Compose stack is unchanged and never publishes its DB port.
        override = work / 'probe.override.yaml'
        override.write_text('services:\n  postgres:\n    ports:\n      - "127.0.0.1::5432"\nnetworks:\n  database:\n    internal: false\n', encoding='utf-8')
        empty_env = work / 'empty.env'
        empty_env.touch()
        prefix = ['docker', 'compose', '--env-file', str(empty_env),
                  '-p', 'livecontrol' + uuid.uuid4().hex[:12],
                  '-f', str(work / 'compose.yaml'), '-f', str(override)]

        def run(*args, input_text=None, timeout=180):
            result = subprocess.run([*prefix, *args], cwd=work, env=env,
                                    input=input_text, capture_output=True, text=True, timeout=timeout)
            if result.returncode:
                # Do not log SQL, token claims, credential values or container output.
                raise RuntimeError('Disposable control fixture command failed: ' + args[0])
            return result.stdout.strip()

        def sql(statement):
            run('exec', '-T', 'postgres', 'sh', '-ec',
                'export PGPASSWORD="$PLATFORM_MIGRATOR_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_migrator -d platform_control -v ON_ERROR_STOP=1 "$@"',
                'sh', '-v', 'issuer=' + issuer, '-v', 'subject=' + subject, '-v', 'sid=' + sid,
                '-v', 'account=' + account, '-v', 'org=' + org, '-v', 'session=' + session,
                '-v', 'other_org=' + other_org, input_text=statement)

        def seed():
            sql("""
BEGIN;
INSERT INTO control.identity_accounts(id,is_active) VALUES (:'account',true);
INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
VALUES (:'org','Live fixture A','restaurant','active','USD','UTC','en'),
       (:'other_org','Live fixture B','restaurant','active','USD','UTC','en');
INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES (:'account',:'org',true);
INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES (:'issuer',:'subject',:'account',true);
INSERT INTO control.customer_sessions(id,account_id,organization_id,issued_at,expires_at)
VALUES (:'session',:'account',:'org',now()-interval '1 minute',now()+interval '10 minutes');
INSERT INTO control.customer_session_bindings(issuer,subject,provider_session_id,account_id,session_id)
VALUES (:'issuer',:'subject',:'sid',:'account',:'session');
COMMIT;
""")

        def revoke():
            sql("UPDATE control.customer_sessions SET revoked_at=now() WHERE id=:'session';")

        def suspend():
            sql("UPDATE control.identity_accounts SET is_active=false WHERE id=:'account';")

        try:
            run('up', '-d', '--wait', 'postgres', timeout=300)
            run('run', '--rm', 'migrate')
            address = run('port', 'postgres', '5432')
            host, port = address.rsplit(':', 1)
            if host != '127.0.0.1' or not port.isdecimal():
                raise RuntimeError('Unexpected disposable database binding')
            config = {
                'PROBE_CONTROL_CONNECTION': f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_runtime;Password={passwords["PLATFORM_RUNTIME_PASSWORD"]};SSL Mode=Disable',
                'PROBE_EXPECTED_ACCOUNT': account, 'PROBE_EXPECTED_ORGANIZATION': org,
                'PROBE_EXPECTED_SESSION': session, 'PROBE_OTHER_ORGANIZATION': other_org,
            }
            yield config, seed, revoke, suspend
        finally:
            run('down', '-v', '--remove-orphans')
            print('PASS: disposable live control database removed', flush=True)
