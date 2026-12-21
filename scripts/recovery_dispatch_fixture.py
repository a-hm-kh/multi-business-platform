"""Actual Keycloak action-email dispatch to an isolated SMTP capture service."""
import json
import os
import secrets
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from live_identity_login import browser_login, require, NoRedirect
from live_session_fixture import control_fixture


def verify_recovery_dispatch(base, root, metadata, bootstrap_password, user, password, subject, mailbox):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    def request(method, path, token=None, fields=None, form=False):
        headers = {'Authorization': 'Bearer ' + token} if token else {}
        data = None
        if fields is not None:
            data = urllib.parse.urlencode(fields).encode('ascii') if form else json.dumps(fields).encode('utf-8')
            headers['Content-Type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
        try:
            response = opener.open(urllib.request.Request(base + path, method=method, headers=headers, data=data), timeout=20)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            payload = response.read(262145)
            require(len(payload) <= 262144, 'Recovery fixture response too large')
            return response.status, payload
    status, payload = request('POST', '/realms/master/protocol/openid-connect/token', fields={
        'grant_type': 'password', 'client_id': 'admin-cli', 'username': 'local-bootstrap',
        'password': bootstrap_password}, form=True)
    require(status == 200, 'Recovery fixture bootstrap failed')
    bootstrap = json.loads(payload)['access_token']
    realm = '/admin/realms/business'
    def read(path, token=bootstrap):
        status, payload = request('GET', path, token)
        require(status == 200, 'Recovery fixture read failed (HTTP ' + str(status) + ')')
        return json.loads(payload)
    config = read(realm)
    config['smtpServer'] = {'host': 'recovery-mail', 'port': '2525', 'from': 'security@example.invalid',
                            'auth': 'false', 'ssl': 'false', 'starttls': 'false'}
    require(request('PUT', realm, bootstrap, config)[0] == 204, 'Disposable recovery SMTP configuration failed')
    profile = read(realm + '/users/' + subject)
    email = profile.get('email')
    require(profile.get('id') == subject and profile.get('emailVerified') is True
            and isinstance(email, str) and email.endswith('@example.invalid'), 'Recovery fixture verified profile mismatch')
    credentials = [c for c in read(realm + '/users/' + subject + '/credentials') if c.get('type') == 'password']
    require(len(credentials) == 1, 'Expected one existing password credential')
    baseline = credentials[0]['id']
    secret = secrets.token_hex(32)
    client_id = 'platform-recovery-provider'
    require(request('POST', realm + '/clients', bootstrap, {
        'clientId': client_id, 'protocol': 'openid-connect', 'enabled': True, 'publicClient': False,
        'clientAuthenticatorType': 'client-secret', 'secret': secret,
        'standardFlowEnabled': False, 'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False,
        'serviceAccountsEnabled': True, 'fullScopeAllowed': True, 'redirectUris': [], 'webOrigins': []})[0] == 201,
        'Disposable recovery provider client creation failed')
    def client_uuid(name):
        clients = read(realm + '/clients?' + urllib.parse.urlencode({'clientId': name}))
        require(len(clients) == 1 and clients[0]['clientId'] == name, 'Unexpected recovery client lookup')
        return clients[0]['id']
    client = client_uuid(client_id)
    manager = client_uuid('realm-management')
    service = read(realm + '/clients/' + client + '/service-account-user')['id']
    role = read(realm + '/clients/' + manager + '/roles/manage-users')
    require(request('POST', realm + '/users/' + service + '/role-mappings/clients/' + manager, bootstrap, [role])[0] == 204,
            'Disposable recovery provider role grant failed')
    scope = [s for s in read(realm + '/client-scopes') if s.get('name') == 'kc-admin-api']
    require(len(scope) == 1 and request('PUT', realm + '/clients/' + client + '/optional-client-scopes/' + scope[0]['id'], bootstrap)[0] == 204,
            'Disposable recovery provider scope grant failed')
    _, _, tokens = browser_login(metadata, base, user, password)
    with control_fixture(root, metadata['issuer'], subject, tokens['access_token'],
                         recovery_dispatch=(baseline, email)) as (db, state):
        def probe(expected):
            result = subprocess.run(['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
                '-c', 'Release', '--no-build', '--no-restore', '--', 'recovery-dispatch'],
                cwd=root, env=dict(os.environ, **db, PROBE_AUTHORITY=metadata['issuer'], PROBE_RECOVERY_PROVIDER_SECRET=secret),
                capture_output=True, text=True, timeout=90)
            require(result.returncode == 0 and result.stdout.strip() == expected, 'Unexpected provider recovery dispatch outcome: expected ' + expected)
        require(state() == '0|0|0|0', 'Recovery did not block original local session')
        probe('Dispatched')
        require(state() == '1|1|0|0', 'Provider recovery dispatch not recorded')
        with opener.open(mailbox + '/provider-recovery', timeout=10) as response:
            received = json.loads(response.read(65536))
        require(received.get('recipient') == email and 'login-actions/action-token' in received.get('body', ''),
                'Expected provider-owned action link in exact fixture recipient mailbox')
        probe('NoClaim')
        try:
            opener.open(mailbox + '/provider-recovery', timeout=10)
        except urllib.error.HTTPError as error:
            require(error.code == 404, 'Unexpected recovery mailbox replay response')
        else:
            raise RuntimeError('Recovery action email dispatched twice')
        print('PASS: real Keycloak password-update action link received by isolated SMTP mailbox; exact replay denied', flush=True)
    # No link use or password change in this increment; full recovery completion
    # requires separately verified credential transition and fresh sign-in.
