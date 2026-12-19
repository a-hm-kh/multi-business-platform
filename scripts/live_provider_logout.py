"""Capture and validate an actual Keycloak backchannel logout in a disposable stack."""
import json
import os
import subprocess
import time
import urllib.error
import urllib.request

from live_identity_login import browser_login, require
from provider_renewal_boundary import token_identity
from live_session_fixture import control_fixture


def verify_live_logout(metadata, base, user, password, subject, root, receiver, introspection_secret):
    http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def take(path):
        try:
            response = http.open(receiver + path, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, response.read()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if take('/ready')[0] == 200:
                break
        except OSError:
            pass
        time.sleep(1)
    else:
        raise RuntimeError('Logout fixture receiver not ready')
    require(take('/take')[0] == 404, 'Unexpected pending logout event')
    request, _, tokens = browser_login(metadata, base, user, password)
    identity = token_identity(tokens['access_token'])
    require(identity[:2] == (metadata['issuer'], subject), 'Unexpected logout fixture account')
    def probe(stage, config, provider_state, secret=introspection_secret):
        env = dict(os.environ, PROBE_AUTHORITY=metadata['issuer'],
                   PROBE_ACCESS_TOKEN=tokens['access_token'], PROBE_ID_TOKEN=tokens['id_token'],
                   PROBE_EXPECTED_SUBJECT=subject, PROBE_SESSION_STAGE=stage,
                   PROBE_INTROSPECTION_SECRET=secret, PROBE_INTROSPECTION_EXPECTED=provider_state, **config)
        result = subprocess.run(
            ['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
             '-c', 'Release', '--no-build', '--no-restore'],
            cwd=root, env=env, capture_output=True, text=True, timeout=90)
        if result.returncode or f'PASS: live token internal account and session eligibility ({stage})' not in result.stdout:
            # Only allowlisted markers, no arbitrary subprocess output or secrets.
            import re
            match = re.search(r'Unexpected probe status: (\d{3}); expected (\d{3})\.', result.stderr)
            detail = ('; HTTP ' + match[1] + ' expected ' + match[2]) if match else ''
            raise RuntimeError('Live internal logout eligibility probe failed: ' + stage + detail)

        require(f'PASS: provider-aware session gate ({provider_state})' in result.stdout,
                'Missing provider-aware session gate evidence')
        print(f'PASS: live access token internal session eligibility ({stage}); provider-aware gate ({provider_state})', flush=True)

    with control_fixture(root, metadata['issuer'], subject, tokens['access_token'], with_receipt_writer=True) as (config, seed, _, _, set_database_available, prepare_restore):
        seed()
        probe('active', config, 'active')
        reconcile_restore = prepare_restore()
        # A stale snapshot remains quarantined if no authoritative committed
        # receipt is available. Do not invent a successful reconciliation.
        try:
            reconcile_restore()
        except RuntimeError as error:
            require(str(error) == 'Missing authoritative committed restore receipt',
                    'Unexpected early restore reconciliation failure')
        else:
            raise RuntimeError('Restore reconciliation accepted missing receipt')
        print('PASS: missing committed receipt prevents restore reconciliation', flush=True)
        # Actual provider rejects invalid confidential-client credentials; the
        # gate must deny access as unavailable, not treat it as a valid token.
        probe('active', config, 'unavailable', '0' * 64)
        status, _, _ = request(metadata['end_session_endpoint'], {
            'client_id': 'business-native', 'refresh_token': tokens['refresh_token']})
        require(status == 204, 'Provider logout failed')
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            status, body = take('/take')
            if status == 200:
                break
            time.sleep(1)
        else:
            raise RuntimeError('Provider did not deliver backchannel logout event')
        # The receiver does not validate anything; the real validator does.
        env = dict(os.environ, PROBE_AUTHORITY=metadata['issuer'],
                   PROBE_LOGOUT_TOKEN=body.decode('ascii'), PROBE_EXPECTED_SUBJECT=subject,
                   PROBE_EXPECTED_SID=identity[2], PROBE_ACCESS_TOKEN=tokens['access_token'],
                   PROBE_ID_TOKEN=tokens['id_token'], **config)
        def invoke(mode):
            return subprocess.run(
                ['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
                 '-c', 'Release', '--no-build', '--no-restore', '--', mode],
                cwd=root, env=dict(env, **config), capture_output=True, text=True, timeout=90)

        # Real outage: provider event has been delivered but the database is stopped.
        # The callback must not acknowledge it. Resume with the same signed event.
        set_database_available(False)
        try:
            failed = invoke('logout-unavailable')
            require(failed.returncode == 0 and
                    'PASS: actual logout HTTP request returns 503 during database outage' in failed.stdout,
                    'Logout HTTP outage check failed')
            print('PASS: actual logout HTTP request returns 503 during database outage; invalid tokens rejected', flush=True)
        finally:
            set_database_available(True)
        # The callback has not committed; local session remains active.
        # Provider state must independently deny the otherwise valid token.
        probe('active', config, 'inactive')
        result = invoke('logout')
        require(result.returncode == 0, 'Live signed logout validation failed (exit ' + str(result.returncode) + ')')
        require('PASS: live Keycloak logout event validated' in result.stdout, 'Missing live logout validation evidence')
        require('PASS: actual logout HTTP callback committed concurrent and repeated deliveries' in result.stdout,
                'Missing live HTTP callback evidence')
        print('PASS: actual logout HTTP callback committed concurrent and repeated deliveries before 200 acknowledgement', flush=True)
        require('PASS: actual verified logout applied by scoped writer' in result.stdout, 'Missing live database writer evidence')
        print('PASS: actual verified logout applied by scoped writer with concurrent and repeated delivery', flush=True)
        probe('revoked', config, 'local-denied')
        reconcile_restore()
        print('PASS: live Keycloak logout event validated using live discovery keys; tampered/access/ID tokens denied', flush=True)
        status, body, _ = request(metadata['token_endpoint'], {
            'grant_type': 'refresh_token', 'client_id': 'business-native',
            'refresh_token': tokens['refresh_token']})
        require(status == 400 and json.loads(body).get('error') == 'invalid_grant',
                'Provider accepted refresh after backchannel logout')
        print('PASS: provider logout refresh denial', flush=True)
