"""Capture and validate an actual Keycloak backchannel logout in a disposable stack."""
import json
import os
import subprocess
import time
import urllib.error
import urllib.request

from live_identity_login import browser_login, require
from provider_renewal_boundary import token_identity


def verify_live_logout(metadata, base, user, password, subject, root, receiver):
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
               PROBE_ID_TOKEN=tokens['id_token'])
    result = subprocess.run(
        ['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
         '-c', 'Release', '--no-build', '--no-restore', '--', 'logout'],
        cwd=root, env=env, capture_output=True, text=True, timeout=90)
    require(result.returncode == 0, 'Live signed logout validation failed (exit ' + str(result.returncode) + ')')
    require('PASS: live Keycloak logout event validated' in result.stdout, 'Missing live logout validation evidence')
    print('PASS: live Keycloak logout event validated using live discovery keys; tampered/access/ID tokens denied', flush=True)
    status, body, _ = request(metadata['token_endpoint'], {
        'grant_type': 'refresh_token', 'client_id': 'business-native',
        'refresh_token': tokens['refresh_token']})
    require(status == 400 and json.loads(body).get('error') == 'invalid_grant',
            'Provider accepted refresh after backchannel logout')
    print('PASS: provider logout refresh denial', flush=True)
