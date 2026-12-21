"""Disposable actual administrator MFA and isolated bearer acceptance."""
import base64
import json
import os
import secrets
import subprocess
import time
import urllib.parse
import urllib.request
import urllib.error

from live_identity_login import browser_login, require, NoRedirect
from live_session_fixture import control_fixture


def claims(token):
    part = token.split('.')[1]
    return json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))


def verify_admin_identity(base, bootstrap_password, root, admin, business,
                          user, password, subject, otp, customer_user, customer_password, introspection_secret, receiver):
    require(base.startswith('http://127.0.0.1:'), 'Admin fixture requires loopback')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def request(method, path, token=None, fields=None, form=False):
        headers = {}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        data = None
        if fields is not None:
            data = urllib.parse.urlencode(fields).encode('ascii') if form else json.dumps(fields).encode('utf-8')
            headers['Content-Type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
        try:
            response = opener.open(urllib.request.Request(base + path, data=data, headers=headers, method=method), timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            payload = response.read(262145)
            require(len(payload) <= 262144, 'Admin fixture response too large')
            return response.status, payload

    def take_admin(expected_sid):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                response = opener.open(receiver + '/admin-take', timeout=5)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                status = response.status
                body = response.read(16385)
            if status == 200:
                require(0 < len(body) <= 16384, 'Invalid captured admin logout length')
                event = claims(body.decode('ascii'))
                require(event.get('iss') == admin['issuer'] and event.get('sub') == subject
                        and event.get('sid') == expected_sid and isinstance(event.get('jti'), str),
                        'Captured admin logout identity mismatch')
                return body.decode('ascii'), event['jti']
            require(status == 404, 'Unexpected admin receiver status')
            time.sleep(1)
        raise RuntimeError('No signed administrator backchannel logout received')

    def bootstrap_token():
        # Bootstrap access is confined to this disposable provider. Acquire
        # fresh credentials for each maintenance phase, never extend lifetimes.
        status, payload = request('POST', '/realms/master/protocol/openid-connect/token', fields={
            'grant_type': 'password', 'client_id': 'admin-cli', 'username': 'local-bootstrap',
            'password': bootstrap_password}, form=True)
        require(status == 200, 'Admin fixture bootstrap failed (HTTP ' + str(status) + ')')
        access = json.loads(payload).get('access_token')
        require(isinstance(access, str) and len(access) > 0, 'Admin fixture bootstrap token missing')
        return access

    token = bootstrap_token()
    status, payload = request('GET', '/admin/realms/platform-admin/clients?clientId=platform-admin-native', token)
    require(status == 200, 'Admin fixture client lookup failed')
    clients = json.loads(payload)
    require(len(clients) == 1 and clients[0]['enabled'] is False, 'Admin client not initially disabled')
    client = clients[0]
    path = '/admin/realms/platform-admin/clients/' + client['id']
    client['enabled'] = True
    require(request('PUT', path, token, client)[0] == 204, 'Disposable admin client enable failed')
    # Deliberately obtain a valid signature and low ACR from the isolated
    # fixture before enforcing the provider minimum. API must reject it.
    _, _, low = browser_login(admin, base, user, password, client_id='platform-admin-native')
    require(claims(low['access_token']).get('acr') != 'enrollment-mfa', 'Low assurance fixture not low')
    client['attributes']['minimum.acr.value'] = 'enrollment-mfa'
    client['attributes']['default.acr.values'] = 'enrollment-mfa'
    require(request('PUT', path, token, client)[0] == 204, 'Disposable minimum MFA configuration failed')
    # Even explicitly requesting level 1 must not yield a password-only token.
    admin_request, _, high = browser_login(admin, base, user, password, otp,
        client_id='platform-admin-native', requested_acr='1')
    original = claims(high['access_token'])
    require(original['sub'] == subject and original['acr'] == 'enrollment-mfa'
            and original['exp'] - original['iat'] <= 300, 'Wrong administrative MFA claims')
    status, payload, _ = admin_request(admin['token_endpoint'], {
        'grant_type': 'refresh_token', 'client_id': 'platform-admin-native', 'refresh_token': high['refresh_token']})
    require(status == 200, 'Administrative refresh failed')
    refreshed = json.loads(payload)
    current = claims(refreshed['access_token'])
    require(current['auth_time'] == original['auth_time'] and current['sid'] == original['sid']
            and current['acr'] == original['acr'] and current['exp'] - current['iat'] <= 300
            and refreshed['refresh_token'] != high['refresh_token'], 'Administrative refresh changed assurance or original authentication')
    _, _, customer = browser_login(business, base, customer_user, customer_password)
    def probe(config, stage, marker, access=None, second_access=None):
        result = subprocess.run(['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
            '-c', 'Release', '--no-build', '--no-restore', '--', 'administrator-identity'],
            cwd=root, env=dict(os.environ, **config, PROBE_BUSINESS_AUTHORITY=business['issuer'],
                PROBE_ADMIN_AUTHORITY=admin['issuer'], PROBE_ADMIN_SUBJECT=subject,
                PROBE_ADMIN_ACCESS=access if access is not None else refreshed['access_token'], PROBE_ADMIN_ID=high['id_token'],
                PROBE_ADMIN_LOW=low['access_token'], PROBE_CUSTOMER_ACCESS=customer['access_token'],
                PROBE_ADMIN_INTROSPECTION_SECRET=introspection_secret, PROBE_ADMIN_STAGE=stage,
                PROBE_ADMIN_SECOND_ACCESS=second_access or ''),
            capture_output=True, text=True, timeout=90)
        if result.returncode:
            import re
            match = re.search(r'Admin identity probe (/[a-z-]+) HTTP (\d{3}) expected (\d{3})', result.stderr)
            detail = ('; ' + match[1] + ' HTTP ' + match[2] + ' expected ' + match[3]) if match else ''
            raise RuntimeError('Administrative probe failed at ' + stage + ' (exit ' + str(result.returncode) + ')' + detail)
        require(marker in result.stdout, 'Missing administrative probe evidence: ' + stage)
        print(marker, flush=True)

    # The still-live MFA token has never issued a local session in this database.
    # A new browser login must use a later OTP counter and original auth_time;
    # neither refresh nor changing the local session ID may satisfy the barrier.
    with control_fixture(root, business['issuer'], claims(customer['access_token'])['sub'],
                         customer['access_token'], admin_grant=(admin['issuer'], subject), admin_reactivated=True) as (config, assert_old_denied):
        probe(config, 'reactivated-old', 'PASS: actual pre-reactivation MFA token is live but cannot issue an unseen local session')
        assert_old_denied()
        # Ensure a new TOTP period even if the previous code was consumed just
        # before the boundary. This wait is inside the disposable CI fixture only.
        time.sleep(31)
        fresh_request, _, fresh = browser_login(admin, base, user, password, otp,
            client_id='platform-admin-native', requested_acr='1')
        fresh_claims = claims(fresh['access_token'])
        require(fresh_claims['sub'] == subject and fresh_claims['sid'] != original['sid']
                and fresh_claims['auth_time'] > original['auth_time']
                and fresh_claims['acr'] == 'enrollment-mfa', 'Fresh administrative MFA login did not establish new identity session')
        probe(config, 'reactivated-fresh', 'PASS: actual new interactive MFA login after reactivation issued and revoked one local session',
              access=fresh['access_token'])
        probe(config, 'reactivated-old', 'PASS: actual pre-reactivation MFA token is live but cannot issue an unseen local session')
    # Reuse the two independently authenticated, still-live provider sessions
    # in a separate disposable control DB. Neither has a local session yet here.
    with control_fixture(root, business['issuer'], claims(customer['access_token'])['sub'],
                         customer['access_token'], admin_grant=(admin['issuer'], subject), admin_management=True) as (config, pending_target):
        probe(config, 'multi-device', 'PASS: actual two independently authenticated administrator devices, scoped list and targeted local revocation',
              second_access=fresh['access_token'])
        target = pending_target()
        require(target == [admin['issuer'], subject, fresh_claims['sid']], 'Pending target binding mismatch')
        # Test-only master bootstrap credential. No such broad capability is
        # granted to an application service or the checked-in realm.
        maintenance = bootstrap_token()
        session_path = '/admin/realms/platform-admin/users/' + urllib.parse.quote(subject, safe='') + '/sessions'
        def provider_sessions():
            status, payload = request('GET', session_path, maintenance)
            require(status == 200, 'Admin provider session lookup failed (HTTP ' + str(status) + ')')
            rows = json.loads(payload)
            require(isinstance(rows, list) and all(isinstance(row.get('id'), str) and row.get('userId') == subject for row in rows),
                    'Admin provider session ownership mismatch')
            return {row['id'] for row in rows}
        before = provider_sessions()
        require(target[2] in before and original['sid'] in before, 'Expected both provider sessions before targeted logout')
        # Actual worker uses a separate confidential realm client, not the
        # disposable master bootstrap. manage-users is still fixture-only.
        realm = '/admin/realms/platform-admin'
        worker_secret = secrets.token_hex(32)
        worker_name = 'platform-admin-reconciliation'
        require(request('POST', realm + '/clients', maintenance, {
            'clientId': worker_name, 'protocol': 'openid-connect', 'enabled': True,
            'publicClient': False, 'clientAuthenticatorType': 'client-secret', 'secret': worker_secret,
            'standardFlowEnabled': False, 'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False,
            'serviceAccountsEnabled': True, 'fullScopeAllowed': True, 'redirectUris': [], 'webOrigins': []})[0] == 201,
            'Disposable admin reconciliation client creation failed')
        def read_admin(path):
            status, payload = request('GET', realm + path, maintenance)
            require(status == 200, 'Disposable reconciliation configuration lookup failed')
            return json.loads(payload)
        def client_uuid(name):
            rows = read_admin('/clients?' + urllib.parse.urlencode({'clientId': name}))
            require(len(rows) == 1 and rows[0]['clientId'] == name, 'Unexpected reconciliation client lookup')
            return rows[0]['id']
        worker_client = client_uuid(worker_name)
        manager = client_uuid('realm-management')
        service = read_admin('/clients/' + worker_client + '/service-account-user')['id']
        role = read_admin('/clients/' + manager + '/roles/manage-users')
        require(request('POST', realm + '/users/' + service + '/role-mappings/clients/' + manager,
                        maintenance, [role])[0] == 204, 'Reconciliation role grant failed')
        scopes = [s for s in read_admin('/client-scopes') if s.get('name') == 'kc-admin-api']
        require(len(scopes) == 1 and request('PUT', realm + '/clients/' + worker_client + '/optional-client-scopes/' + scopes[0]['id'],
                maintenance)[0] == 204, 'Reconciliation Admin API scope grant failed')
        def run_worker(expected):
            result = subprocess.run(['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
                '-c', 'Release', '--no-build', '--no-restore', '--', 'admin-reconciliation'],
                cwd=root, env=dict(os.environ, **config, PROBE_AUTHORITY=admin['issuer'],
                PROBE_ADMIN_RECONCILIATION_SECRET=worker_secret), capture_output=True, text=True, timeout=90)
            import re
            stage = re.search(r'ADMIN_RECONCILIATION_STAGE:([a-zA-Z0-9-]{1,80})', result.stderr)
            actual = result.stdout.strip()
            safe_actual = actual if actual in ('Empty', 'Pending', 'Observed') else 'unexpected'
            require(result.returncode == 0 and actual == expected,
                    'Administrative reconciliation worker expected ' + expected + '; actual ' + safe_actual
                    + ('; stage ' + stage[1] if stage else '') + '; exit ' + str(result.returncode))
        run_worker('Observed')
        run_worker('Empty')
        print('PASS: actual dedicated administrative reconciliation worker committed provider absence before signed callback application', flush=True)
        after = provider_sessions()
        require(after == before - {target[2]}, 'Targeted provider logout changed unrelated sessions')
        logout_token, _ = take_admin(target[2])
        result = subprocess.run(['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
            '-c', 'Release', '--no-build', '--no-restore', '--', 'administrator-logout'],
            cwd=root, env=dict(os.environ, **config, PROBE_AUTHORITY=admin['issuer'],
                PROBE_EXPECTED_SUBJECT=subject, PROBE_EXPECTED_SID=target[2],
                PROBE_LOGOUT_TOKEN=logout_token, PROBE_ACCESS_TOKEN=fresh['access_token'],
                PROBE_ID_TOKEN=fresh['id_token'], PROBE_CUSTOMER_ACCESS=customer['access_token']),
            capture_output=True, text=True, timeout=90)
        require(result.returncode == 0 and 'PASS: actual verified logout applied by scoped writer with concurrent and repeated delivery' in result.stdout,
                'Targeted admin logout signed receipt failed')
        probe(config, 'multi-device-after-provider', 'PASS: actual targeted upstream administrator logout denied only the revoked device',
              second_access=fresh['access_token'])
        status, payload, _ = fresh_request(admin['token_endpoint'], {
            'grant_type': 'refresh_token', 'client_id': 'platform-admin-native', 'refresh_token': fresh['refresh_token']})
        require(status == 400 and json.loads(payload).get('error') == 'invalid_grant', 'Revoked target refresh was accepted')
        print('PASS: actual targeted admin provider refresh denied; actor provider session preserved', flush=True)

    # Separate disposable databases preserve the previous local revocation test
    # and independently prove external logout denial before any local revocation.
    with control_fixture(root, business['issuer'], claims(customer['access_token'])['sub'],
                         customer['access_token'], admin_grant=(admin['issuer'], subject)) as config:
        probe(config, 'local-revoke', 'PASS: actual administrator local session issued and resolved; simulated transport outage denied')
    with control_fixture(root, business['issuer'], claims(customer['access_token'])['sub'],
                         customer['access_token'], admin_grant=(admin['issuer'], subject), admin_logout=True) as (config, restart, snapshot, exact_evidence):
        probe(config, 'active', 'PASS: actual MFA admin identity accepted')
        require(snapshot() == '1|0|1|0|0|0|0|0', 'Unexpected initial admin callback state')
        status, _, _ = admin_request(admin['end_session_endpoint'], {
            'client_id': 'platform-admin-native', 'refresh_token': refreshed['refresh_token']})
        require(status == 204, 'Administrative provider logout failed')
        logout_token, event_id = take_admin(original['sid'])
        probe(config, 'callback-before', 'PASS: actual administrator provider logout denied access at callback-before')
        require(snapshot() == '1|0|1|0|0|0|0|0', 'Provider denial unexpectedly revoked local record')
        def callback(mode, marker):
            env = dict(os.environ, **config, PROBE_AUTHORITY=admin['issuer'],
                       PROBE_EXPECTED_SUBJECT=subject, PROBE_EXPECTED_SID=original['sid'],
                       PROBE_LOGOUT_TOKEN=logout_token, PROBE_ACCESS_TOKEN=refreshed['access_token'],
                       PROBE_ID_TOKEN=high['id_token'], PROBE_CUSTOMER_ACCESS=customer['access_token'])
            result = subprocess.run(['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
                '-c', 'Release', '--no-build', '--no-restore', '--', mode],
                cwd=root, env=env, capture_output=True, text=True, timeout=90)
            require(result.returncode == 0 and marker in result.stdout, 'Admin signed logout HTTP probe failed: ' + mode)
            print(marker, flush=True)
        restart(False)
        try:
            callback('administrator-logout-unavailable', 'PASS: actual logout HTTP request returns 503 during database outage; invalid tokens rejected')
        finally:
            restart(True)
        require(snapshot() == '1|0|1|0|0|0|0|0', 'Unavailable callback changed state')
        callback('administrator-logout', 'PASS: actual logout HTTP callback committed concurrent and repeated deliveries before 200 acknowledgement')
        require(snapshot() == '1|1|1|1|1|1|0|0', 'Admin callback state mismatch')
        restart(False)
        restart(True)
        callback('administrator-logout', 'PASS: actual logout HTTP callback committed concurrent and repeated deliveries before 200 acknowledgement')
        require(snapshot() == '1|1|1|1|1|1|0|0', 'Restart/replay changed callback state')
        require(exact_evidence(event_id, original['sid']) == '1|1|1', 'Exact admin receipt, barrier or revocation missing')
        probe(config, 'callback-after', 'PASS: actual administrator provider logout denied access at callback-after')
    print('PASS: real administrative password plus OTP, provider minimum assurance, original auth_time preserved on rotating refresh, cross-realm and low-assurance bearer denial', flush=True)
    # The committed realm configuration stays disabled; restore disposable
    # client state too, without introducing any production authorization.
    # The long-running logout/outage/restart checks may outlive the original
    # master-realm access token. Do not reuse it for the cleanup mutation.
    cleanup_token = bootstrap_token()
    status, payload = request('GET', path, cleanup_token)
    require(status == 200, 'Disposable admin client cleanup lookup failed (HTTP ' + str(status) + ')')
    cleanup_client = json.loads(payload)
    require(cleanup_client.get('id') == client['id']
            and cleanup_client.get('clientId') == 'platform-admin-native'
            and cleanup_client.get('enabled') is True, 'Unexpected disposable admin client cleanup state')
    cleanup_client['enabled'] = False
    status, _ = request('PUT', path, cleanup_token, cleanup_client)
    require(status == 204, 'Disposable admin client disable failed (HTTP ' + str(status) + ')')
    status, payload = request('GET', path, cleanup_token)
    require(status == 200 and json.loads(payload).get('enabled') is False,
            'Disposable admin client disable readback failed (HTTP ' + str(status) + ')')
    print('PASS: disposable admin native client disabled and independently read back using fresh fixture bootstrap token', flush=True)
