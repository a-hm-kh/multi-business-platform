#!/usr/bin/env python3
"""Run the actual foundation gate in a disposable copy. Python 3.10+ required.
No production data, no existing Compose volumes, no existing .env are used.
"""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]


def main():
    report = ROOT / 'foundation-verification.txt'
    with report.open('w', encoding='utf-8') as log:
        secrets = []

        def emit(text):
            for secret in secrets:
                text = text.replace(secret, '[REDACTED]')
            print(text, flush=True)
            log.write(text + '\n')
            log.flush()

        emit('Foundation verification 0.2 — ' + datetime.now(timezone.utc).isoformat())
        missing = [name for name in ('dotnet', 'docker') if shutil.which(name) is None]
        if missing:
            emit('GATE BLOCKED: missing executable(s): ' + ', '.join(missing))
            return 2
        # The existing smoke suite targets port 5080. Refuse to interfere with other apps.
        try:
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 5080))
        except OSError:
            emit('GATE BLOCKED: TCP port 5080 unavailable. Stop the conflicting local service first.')
            return 2
        with tempfile.TemporaryDirectory(prefix='platform-verify-') as tmp:
            work = Path(tmp) / 'source'
            shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns(
                '.git', '.env', '.env.*', 'bin', 'obj', 'TestResults', '__pycache__',
                'foundation-verification.txt', '*.pfx', '*.pem', '*.key'))
            env = dict(os.environ)
            # Do not let inherited Compose or credential settings target another project.
            for key in list(env):
                if key.startswith(('COMPOSE_', 'PLATFORM_')) or key == 'PYTHONOPTIMIZE':
                    del env[key]
            env['COMPOSE_PROJECT_NAME'] = 'platformverify' + uuid.uuid4().hex[:12]
            env['PYTHONUNBUFFERED'] = '1'
            env['DOTNET_CLI_TELEMETRY_OPTOUT'] = '1'
            emit('Disposable Compose project: ' + env['COMPOSE_PROJECT_NAME'])
            # Refuse remote Docker endpoints; the smoke suite is intentionally local.
            endpoint = env.get('DOCKER_HOST') if not env.get('DOCKER_CONTEXT') else None
            if not endpoint:
                try:
                    context = subprocess.run(['docker', 'context', 'inspect', '--format',
                                              '{{.Endpoints.docker.Host}}'], cwd=work, env=env,
                                             capture_output=True, text=True, timeout=15, check=True)
                    endpoint = context.stdout.strip()
                except (OSError, subprocess.SubprocessError):
                    emit('GATE BLOCKED: cannot inspect Docker context.')
                    return 2
            if not endpoint.startswith(('unix://', 'npipe://')):
                emit('GATE BLOCKED: select a local Docker Engine context.')
                return 2

            def run(args, timeout=600):
                emit('RUN: ' + ' '.join(args))
                try:
                    result = subprocess.run(args, cwd=work, env=env, stdout=subprocess.PIPE,
                                            stderr=subprocess.STDOUT, text=True, errors='replace', timeout=timeout)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    emit('BLOCKED: ' + type(exc).__name__)
                    return False
                if result.stdout:
                    emit(result.stdout.rstrip())
                emit('EXIT: ' + str(result.returncode))
                return result.returncode == 0

            started = False
            passed = False
            cleanup = True
            try:
                steps = [ ['dotnet', '--version'], ['docker', 'compose', 'version'],
                          ['docker', 'info', '--format', '{{.ServerVersion}}'],
                          ['dotnet', 'restore', 'Platform.slnx'],
                          ['dotnet', 'build', 'Platform.slnx', '-c', 'Release', '--no-restore'],
                          ['dotnet', 'test', 'Platform.slnx', '-c', 'Release', '--no-build', '--no-restore'] ]
                if all(run(step) for step in steps) and run([sys.executable, 'scripts/setup-dev.py']):
                    secrets.extend(line.split('=', 1)[1] for line in (work / '.env').read_text().splitlines() if '=' in line)
                    if run(['docker', 'compose', 'config', '--quiet']):
                        started = True
                        passed = run(['docker', 'compose', 'up', '-d', '--build'], 1200) and run([sys.executable, 'scripts/smoke-test.py'], 600)
            finally:
                if started:
                    cleanup = run(['docker', 'compose', 'down', '-v', '--remove-orphans'], 180)
                if not cleanup:
                    emit('WARNING: automatic cleanup failed for the disposable Compose project.')
            emit('RUNTIME GATE: ' + ('PASS' if passed and cleanup else 'NOT PASSED'))
            emit('This verifies the foundation slice only; no production or full Phase 1 approval.')
            return 0 if passed and cleanup else 1


if __name__ == '__main__':
    sys.exit(main())
