"""Actual retained-control-revision rollback gate; synthetic data only.

Two disposable PostgreSQL clusters and the actual .NET maintenance
commands. The old logical dump is held only in fixture-process memory.
No production restore, public DB port, witness reset or release.
"""
import os
import secrets
import subprocess
import time
import uuid


def verify_control_revision_restore(root):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('SHIFT_IDENTITY_', 'PG', 'PLATFORM_', 'POSTGRES_'))}
    endpoint = env.get('DOCKER_HOST') if not env.get('DOCKER_CONTEXT') else None
    if not endpoint:
        result = subprocess.run(['docker', 'context', 'inspect', '--format',
                                 '{{.Endpoints.docker.Host}}'], env=env,
                                capture_output=True, text=True, timeout=15, check=True)
        endpoint = result.stdout.strip()
    if not endpoint.startswith(('unix://', 'npipe://')):
        raise RuntimeError('Control revision fixture requires local Docker')
    suffix = uuid.uuid4().hex[:16]
    network = 'shift-revision-net-' + suffix
    control = 'shift-revision-control-' + suffix
    witness = 'shift-revision-witness-' + suffix
    bootstrap = secrets.token_hex(32)
    migrator = secrets.token_hex(32)
    runtime = secrets.token_hex(32)
    witness_password = secrets.token_hex(32)
    control_reader_password = secrets.token_hex(32)
    roles = {role: secrets.token_hex(32) for role in (
        'platform_witness_reader', 'platform_witness_mirror',
        'platform_witness_bootstrap', 'platform_witness_incident',
        'platform_witness_archive', 'platform_witness_restore_reviewer',
        'platform_witness_restore_release', 'platform_witness_control_revision_mirror')}
    containers = []
    network_created = False

    def docker(*args, input_text=None, extra_env=None, timeout=90, expected=0):
        proc = subprocess.run(['docker', *args], env=dict(env, **(extra_env or {})),
                              input=input_text, capture_output=True, text=True, timeout=timeout)
        if proc.returncode != expected:
            # Command, SQL and process output may contain fixture credentials;
            # only fixed stage names leave this fixture.
            raise RuntimeError('Control revision Docker stage failed: ' + args[0])
        return proc.stdout.strip()

    def start(name, user, database, password, extra=None):
        values = {'POSTGRES_PASSWORD': password, **(extra or {})}
        flags = []
        for key in values:
            flags += ['-e', key]
        docker('run', '-d', '--name', name, '--network', network,
               '-p', '127.0.0.1::5432', '-e', 'POSTGRES_USER=' + user,
               '-e', 'POSTGRES_DB=' + database, '-e', 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256',
               *flags, 'postgres:17.12', extra_env=values, timeout=120)
        containers.append(name)
        wait(name, user, database)

    def wait(name, user, database):
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            proc = subprocess.run(['docker', 'exec', name, 'pg_isready', '-h', '127.0.0.1',
                                   '-U', user, '-d', database], env=env, capture_output=True, timeout=10)
            if proc.returncode == 0:
                return
            time.sleep(1)
        raise RuntimeError('Control revision database not ready')

    def address(name):
        host, port = docker('port', name, '5432/tcp').rsplit(':', 1)
        if host != '127.0.0.1' or not port.isdecimal():
            raise RuntimeError('Unexpected disposable control/witness binding')
        return port

    def psql(name, user, password, database, statement, expected=0, timeout=90):
        return docker('exec', '-i', '-e', 'PGPASSWORD', name, 'psql',
                      '-h', '127.0.0.1', '-U', user, '-d', database,
                      '-X', '-q', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
                      input_text=statement, extra_env={'PGPASSWORD': password},
                      expected=expected, timeout=timeout)

    def local(statement, user='platform_migrator', password=migrator):
        return psql(control, user, password, 'platform_control', statement)

    def independent(statement, user='postgres', password=witness_password):
        return psql(witness, user, password, 'platform_security_witness', statement)

    def connection(port, database, user, password):
        return (f'Host=127.0.0.1;Port={port};Database={database};Username={user};'
                f'Password={password};SSL Mode=Disable;Pooling=false')

    def require(condition, stage):
        if not condition:
            raise RuntimeError('Control revision assertion failed: ' + stage)

    try:
        docker('network', 'create', network)
        network_created = True
        start(control, 'platform_bootstrap', 'platform_control', bootstrap,
              {'PLATFORM_MIGRATOR_PASSWORD': migrator, 'PLATFORM_RUNTIME_PASSWORD': runtime})
        start(witness, 'postgres', 'platform_security_witness', witness_password)
        # Reuse the actual application bootstrap and ALL ordered migrations;
        # no mock control schema and no skipped trigger/function definitions.
        docker('exec', '-i', control, 'bash', '-s',
               input_text=(root / 'infrastructure/postgres/01-bootstrap.sh').read_text(encoding='utf-8'))
        migrations = sorted((root / 'database/platform/migrations').glob('[0-9][0-9][0-9][0-9]_*.sql'))
        require(len(migrations) >= 60, 'actual control migrations missing')
        psql(control, 'platform_migrator', migrator, 'platform_control',
             '\n'.join(path.read_text(encoding='utf-8') for path in migrations), timeout=180)
        local("CREATE ROLE platform_journal_access_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT "
              "NOREPLICATION NOBYPASSRLS PASSWORD '" + control_reader_password + "';",
              'platform_bootstrap', bootstrap)
        local("GRANT CONNECT ON DATABASE platform_control TO platform_journal_access_runtime;",
              'platform_bootstrap', bootstrap)
        local("""GRANT USAGE ON SCHEMA control TO platform_journal_access_runtime;
GRANT EXECUTE ON FUNCTION control.read_security_revision_head(),control.read_security_revision_anchor(bigint),
control.read_security_revisions(bigint) TO platform_journal_access_runtime;""")
        for role, password in roles.items():
            independent("CREATE ROLE " + role + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT "
                        "NOREPLICATION NOBYPASSRLS PASSWORD '" + password + "';")
        independent((root / 'infrastructure/security-witness/install.sql').read_text(encoding='utf-8'))
        control_port, witness_port = address(control), address(witness)
        local_connection = connection(control_port, 'platform_control',
                                      'platform_journal_access_runtime', control_reader_password)
        issuer = 'http://127.0.0.1:5081/realms/business'
        prefix = 'SHIFT_IDENTITY_MAINTENANCE_'
        api = root / 'apps/backend/Platform.Api/bin/Release/net10.0/Platform.Api.dll'
        require(api.is_file(), 'actual release API build unavailable')

        def invoke(kind, role, expected, marker):
            # The live project reference builds this actual API executable.
            # Do not invoke dotnet build here or pass secrets as CLI args.
            witness_connection = connection(witness_port, 'platform_security_witness', role, roles[role])
            cfg = dict(env, DOTNET_ENVIRONMENT='Development', ASPNETCORE_ENVIRONMENT='Development')
            cfg.update({prefix + 'ENABLED': '1', prefix + 'KIND': kind,
                        prefix + 'CONNECTION': witness_connection,
                        prefix + 'JOURNAL_ACCESS_CONNECTION': local_connection,
                        prefix + 'AUTHORITY': issuer,
                        prefix + 'WITNESS_INCIDENT_CONNECTION': connection(
                            witness_port, 'platform_security_witness', 'platform_witness_incident',
                            roles['platform_witness_incident'])})
            result = subprocess.run(['dotnet', str(api), '--identity-maintenance-once'],
                                    cwd=root, env=cfg, capture_output=True, text=True, timeout=90)
            require(result.returncode == expected and result.stdout.strip() == marker, kind)

        def head():
            result = local("SELECT epoch,head,anchor,healthy FROM control.read_security_revision_head();").split('|')
            require(len(result) == 4 and result[3] == 't', 'actual control capture health')
            return result[0], int(result[1]), result[2]

        def check(current):
            invoke('control-revision-check', 'platform_witness_reader', 0 if current else 1,
                   'control revision current' if current else 'control revision denied')

        def retain():
            invoke('control-revision-monitor', 'platform_witness_control_revision_mirror', 0,
                   'control-revision Current')

        epoch, zero, initial_anchor = head()
        require(zero == 0 and initial_anchor == str(uuid.UUID(int=0)), 'initial empty control stream')
        invoke('control-revision-register', 'platform_witness_bootstrap', 0, 'control revision registered')
        check(True)
        org, account, subject, session = [str(uuid.uuid4()) for _ in range(4)]
        sid = 'revision-fixture-' + suffix
        local(f"""BEGIN;
INSERT INTO control.identity_accounts(id,is_active) VALUES('{account}',true);
INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES('{org}','Control revision fixture','restaurant','active','USD','UTC','en');
INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES('{account}','{org}',true);
INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES('{issuer}','{subject}','{account}',true);
INSERT INTO control.customer_sessions(id,account_id,organization_id,issued_at,expires_at,authenticated_at)
 VALUES('{session}','{account}','{org}',clock_timestamp(),date_trunc('second',clock_timestamp())+interval '12 hours',
 date_trunc('second',clock_timestamp()));
INSERT INTO control.customer_session_bindings(issuer,subject,provider_session_id,account_id,session_id)
 VALUES('{issuer}','{subject}','{sid}','{account}','{session}');
COMMIT;""")
        before = head()
        require(before[0] == epoch and before[1] == 1, 'one revision for multi-table transaction')
        check(False)
        retain()
        check(True)
        local(f"BEGIN; UPDATE control.identity_accounts SET is_active=false WHERE id='{account}'; ROLLBACK;")
        require(head() == before, 'rolled back suspension must not advance committed revision')
        # Actual logical backup from before a committed local-only denial.
        # This synthetic fixture intentionally retains it in memory only.
        stale = docker('exec', '-e', 'PGPASSWORD', control, 'pg_dump',
                       '-h', '127.0.0.1', '-U', 'platform_bootstrap', '-d', 'platform_control',
                       '--format=plain', '--no-password', extra_env={'PGPASSWORD': bootstrap}, timeout=120)
        require('PostgreSQL database dump' in stale, 'stale logical backup')
        local(f"""BEGIN;
SELECT control.revoke_customer_session('{issuer}','{subject}','{sid}');
UPDATE control.identity_accounts SET is_active=false WHERE id='{account}';
COMMIT;""")
        denied = local(f"""SELECT (SELECT NOT is_active FROM control.identity_accounts WHERE id='{account}'),
 (SELECT revoked_at IS NOT NULL FROM control.customer_sessions WHERE id='{session}');""")
        require(denied == 't|t', 'actual local-only suspension and revocation')
        after = head()
        require(after[0] == before[0] and after[1] == before[1]+1 and after[2] != before[2],
                'one committed denial revision')
        check(False)
        retain()
        check(True)
        # Destroy the original logical control database, then restore its
        # actual older dump. Never replace or reset the independent witness.
        psql(control, 'platform_bootstrap', bootstrap, 'postgres',
             'DROP DATABASE platform_control WITH (FORCE);')
        psql(control, 'platform_bootstrap', bootstrap, 'postgres',
             'CREATE DATABASE platform_control TEMPLATE template0;')
        psql(control, 'platform_bootstrap', bootstrap, 'platform_control',
             'REVOKE ALL ON DATABASE platform_control FROM PUBLIC; GRANT CONNECT ON DATABASE platform_control TO platform_migrator,platform_runtime,platform_journal_access_runtime;')
        psql(control, 'platform_bootstrap', bootstrap, 'platform_control',
             stale + '\n', timeout=180)
        require(head() == before, 'actual old control state restored')
        restored = local(f"""SELECT (SELECT is_active FROM control.identity_accounts WHERE id='{account}'),
 (SELECT revoked_at IS NULL FROM control.customer_sessions WHERE id='{session}');""")
        require(restored == 't|t', 'stale dump contains otherwise eligible local state')
        check(False)
        invoke('control-revision-monitor', 'platform_witness_control_revision_mirror', 1,
               'control-revision Fenced')
        expected = f'{after[0]}|{after[1]}|{after[2]}|t|t'
        require(independent('SELECT epoch,head,anchor,fenced,healthy FROM witness.read_control_revision_head();')
                == expected, 'durable independent history mismatch fence')
        docker('restart', witness)
        wait(witness, 'postgres', 'platform_security_witness')
        # Re-resolve the dynamic port after actual restart.
        witness_port = address(witness)
        require(independent('SELECT epoch,head,anchor,fenced,healthy FROM witness.read_control_revision_head();')
                == expected, 'witness restart preserves later denial marker and fence')
        check(False)
        print('PASS: actual control-only suspension/revocation advances independent revision; real stale logical restore denied and durable witness fence survives restart', flush=True)
    finally:
        cleanup = []
        for name in reversed(containers):
            try:
                docker('rm', '-f', '-v', name)
            except RuntimeError:
                cleanup.append(name)
        if network_created:
            try:
                docker('network', 'rm', network)
            except RuntimeError:
                cleanup.append(network)
        if cleanup:
            raise RuntimeError('Disposable control revision fixture cleanup failed')
