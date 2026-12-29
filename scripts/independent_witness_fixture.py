"""Actual independent disposable PostgreSQL witness capability regression.

This tests the witness installer, authenticated distinct database logins,
append-only semantics and persisted denial. It does NOT prove restored
Keycloak/control state, full source capture, or authorize release.
"""
import os
import secrets
import subprocess
import time
import uuid


def verify_independent_witness(root):
    # Do not let a remote Docker context or inherited fixture password target
    # another environment. All writes are confined to this random container.
    env = dict(os.environ)
    endpoint = env.get('DOCKER_HOST') if not env.get('DOCKER_CONTEXT') else None
    if not endpoint:
        ctx = subprocess.run(['docker', 'context', 'inspect', '--format',
                              '{{.Endpoints.docker.Host}}'], capture_output=True,
                             text=True, timeout=15, check=True, env=env)
        endpoint = ctx.stdout.strip()
    if not endpoint.startswith(('unix://', 'npipe://')):
        raise RuntimeError('Witness fixture requires a local Docker Engine')
    name = 'shift-witness-fixture-' + uuid.uuid4().hex[:16]
    password = secrets.token_hex(32)
    roles = {role: secrets.token_hex(32) for role in (
        'platform_witness_reader', 'platform_witness_mirror',
        'platform_witness_bootstrap', 'platform_witness_incident',
        'platform_witness_archive', 'platform_witness_restore_reviewer', 'platform_witness_restore_release', 'platform_witness_control_revision_mirror')}
    env['POSTGRES_PASSWORD'] = password
    created = False

    def docker(args, input_text=None, command_env=None, allow_failure=False, timeout=60):
        proc = subprocess.run(['docker'] + args, input=input_text, env=command_env or env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, timeout=timeout)
        if proc.returncode != 0 and not allow_failure:
            # Never include raw SQL, database output or credentials in logs.
            raise RuntimeError('Disposable witness fixture command failed: ' + args[0])
        return proc

    def sql(statement, role='postgres', expect_failure=False):
        command_env = dict(env)
        command_env['PGPASSWORD'] = password if role == 'postgres' else roles[role]
        proc = docker(['exec', '-i', '-e', 'PGPASSWORD', name, 'psql',
                       '-h', '127.0.0.1', '-U', role, '-d', 'platform_security_witness',
                       '-X', '-q', '-A', '-t', '-v', 'ON_ERROR_STOP=1'],
                      statement, command_env, expect_failure)
        if expect_failure:
            if proc.returncode == 0:
                raise RuntimeError('Unauthorized witness capability succeeded')
            return None
        return proc.stdout.strip()

    def check(statement, role, expected):
        if sql(statement, role) != expected:
            raise RuntimeError('Witness fixture assertion failed')

    def wait():
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            proc = docker(['exec', name, 'pg_isready', '-h', '127.0.0.1',
                           '-U', 'postgres', '-d', 'platform_security_witness'],
                          allow_failure=True, timeout=10)
            if proc.returncode == 0:
                return
            time.sleep(1)
        raise RuntimeError('Disposable witness PostgreSQL did not become ready')

    try:
        docker(['run', '-d', '--name', name, '--network', 'none',
                '-e', 'POSTGRES_PASSWORD', '-e', 'POSTGRES_DB=platform_security_witness',
                '-e', 'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256', 'postgres:17.12'],
               timeout=120)
        created = True
        wait()
        for role, secret in roles.items():
            sql("CREATE ROLE " + role + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT "
                "NOREPLICATION NOBYPASSRLS PASSWORD '" + secret + "';")
        sql((root / 'infrastructure/security-witness/install.sql').read_text(encoding='utf-8'))
        business = 'http://127.0.0.1:5081/realms/business'
        admin = 'http://127.0.0.1:5081/realms/platform-admin'
        epoch, admin_epoch, event, subject, incident, archive = [str(uuid.uuid4()) for _ in range(6)]
        empty = str(uuid.UUID(int=0))
        bootstrap, mirror, reader, incident_role, archive_role = (
            'platform_witness_bootstrap', 'platform_witness_mirror',
            'platform_witness_reader', 'platform_witness_incident', 'platform_witness_archive')
        check(f"SELECT witness.register_stream('{business}','{epoch}');", bootstrap, 't')
        check(f"SELECT witness.register_stream('{admin}','{admin_epoch}');", bootstrap, 't')
        check(f"SELECT witness.register_stream('{business}','{admin_epoch}');", bootstrap, 'f')
        sql(f"SELECT witness.register_stream('{business}','{epoch}');", reader, expect_failure=True)
        sql('SELECT * FROM witness.entries;', reader, expect_failure=True)
        sql('DELETE FROM witness.streams;', mirror, expect_failure=True)
        occurred = sql("SELECT clock_timestamp()::text;")
        entry = (f"SELECT witness.retain_entry('{business}','{epoch}',1,'{event}','{empty}',"
                 f"'{subject}','password_changed','{occurred}'::timestamptz);")
        check(entry, mirror, 't')
        check(entry, mirror, 't')
        check(entry.replace("'password_changed'", "'provider_account_changed'"), mirror, 'f')
        check(entry.replace(',1,', ',3,'), mirror, 'f')
        check(f"SELECT head,anchor,fenced FROM witness.read_head('{business}');", reader, f'1|{event}|f')
        check(f"SELECT head,anchor,fenced FROM witness.read_head('{admin}');", reader, f'0|{empty}|f')
        # Control-only changes have their own append-only chain and do not
        # advance either provider head. Exact retained retries only.
        control_epoch, revision = str(uuid.uuid4()), str(uuid.uuid4())
        revision_role='platform_witness_control_revision_mirror'
        check(f"SELECT witness.register_control_revision('{control_epoch}');", bootstrap, 't')
        rev=f"SELECT witness.retain_control_revision('{control_epoch}',1,'{revision}','{empty}','{occurred}'::timestamptz);"
        check(rev, revision_role, 't')
        check(rev, revision_role, 't')
        check(rev.replace(',1,',',3,'), revision_role, 'f')
        sql(rev, mirror, expect_failure=True)
        check("SELECT head,anchor,healthy FROM witness.read_control_revision_head();",reader,f'1|{revision}|t')
        docker(['restart', name], timeout=60)
        wait()
        check(f"SELECT head,anchor,fenced FROM witness.read_head('{business}');", reader, f'1|{event}|f')
        sql(f"SELECT witness.open_restore_fence('{incident}','planned_restore');", mirror, expect_failure=True)
        check(f"SELECT witness.open_restore_fence('{incident}','planned_restore');", incident_role, 't')
        check("SELECT fenced FROM witness.read_control_revision_head();",reader,'t')
        check(rev.replace(',1,',',2,').replace(revision,str(uuid.uuid4())).replace(empty,revision),revision_role,'f')
        check(f"SELECT head,anchor,fenced FROM witness.read_head('{business}');", reader, f'1|{event}|t')
        check(f"SELECT head,anchor,fenced FROM witness.read_head('{admin}');", reader, f'0|{empty}|t')
        check(entry, mirror, 't')  # exact retained replay remains available
        check(entry.replace(',1,', ',2,').replace(event, str(uuid.uuid4())).replace(empty, event), mirror, 'f')
        check(f"SELECT witness.register_stream('{business}','{epoch}');", bootstrap, 'f')
        # SQL pin boundary only. The signed-byte verifier has separate unit
        # cases; these synthetic digests are NOT live cryptographic evidence.
        digest, one, two, control, provider = ["decode('" + c * 64 + "','hex')" for c in '12345']
        pin = (f"SELECT witness.pin_archive_manifest('{incident}','{archive}',{digest},{one},{two},"
               f"{control},{provider},clock_timestamp(),'{business}','{epoch}',1,'{event}',"
               f"'{admin}','{admin_epoch}',0,'{empty}');")
        sql(pin, mirror, expect_failure=True)
        check(pin.replace(f"1,'{event}'", f"0,'{empty}'"), archive_role, 'f')
        check(pin, archive_role, 't')
        check(pin, archive_role, 'f')
        match = f"SELECT witness.matches_archive_manifest('{incident}','{archive}',{digest},{one},{two});"
        check(match, reader, 't')
        check(match.replace(digest, provider), reader, 'f')
        sql('DELETE FROM witness.restore_fences;', archive_role, expect_failure=True)
        check(f"SELECT fenced FROM witness.read_head('{business}');", reader, 't')
        # A v1 pin must never be accepted for release. Actual v2 signature
        # and full-state verification remain separate from this SQL boundary.
        review_role='platform_witness_restore_reviewer'
        release_role='platform_witness_restore_release'
        release_id=str(uuid.uuid4())
        proposal=f"SELECT witness.propose_exact_restore_release('{release_id}','{incident}','{archive}',{digest});"
        check(proposal, review_role, 'f')
        sql(proposal, mirror, expect_failure=True)
        check(f"SELECT witness.complete_exact_restore_release('{release_id}','{incident}','{archive}',{digest});", release_role, 'f')
        check(f"SELECT fenced FROM witness.read_head('{business}');", reader, 't')
        print('PASS: independent PostgreSQL witness exact append/replay, isolation, restart, durable two-realm fence and archive pin boundary', flush=True)
    finally:
        if created:
            docker(['rm', '-f', '-v', name], timeout=60)
