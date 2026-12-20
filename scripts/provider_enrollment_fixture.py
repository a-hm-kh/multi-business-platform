"""Configure and exercise disposable Keycloak provisioning service, never production."""
import base64
import json
import os
import secrets
import subprocess
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def verify_provider_provisioning(base, bootstrap_password, root):
    require(base.startswith('http://127.0.0.1:'), 'Provisioning fixture requires loopback')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def request(method, path, token=None, fields=None, form=False):
        headers = {}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        data = None
        if fields is not None:
            data = (urllib.parse.urlencode(fields).encode('ascii') if form
                    else json.dumps(fields).encode('utf-8'))
            headers['Content-Type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            response = opener.open(req, timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            payload = response.read(262145)
            require(len(payload) <= 262144, 'Provisioning fixture response too large')
            return response.status, payload

    # Master bootstrap is solely for setup in the fresh disposable stack.
    # The actual adapter receives only a separate confidential business client.
    status, payload = request('POST', '/realms/master/protocol/openid-connect/token', fields={
        'grant_type': 'password', 'client_id': 'admin-cli',
        'username': 'local-bootstrap', 'password': bootstrap_password}, form=True)
    require(status == 200, 'Fixture bootstrap authentication failed')
    admin = json.loads(payload)['access_token']
    realm = '/admin/realms/business'

    def admin_json(path):
        status, payload = request('GET', realm + path, admin)
        require(status == 200, 'Fixture administration lookup failed')
        return json.loads(payload)

    def put(path, fields):
        status, _ = request('PUT', realm + path, admin, fields)
        require(status == 200 or status == 204, 'Fixture administration update failed')

    profile = admin_json('/users/profile')
    for name in ('platformEnrollmentOwner', 'platformEnrollmentOrganization'):
        require(not any(a.get('name') == name for a in profile['attributes']), 'Unexpected existing provisioning attribute')
        profile['attributes'].append({
            'name': name, 'multivalued': False,
            'permissions': {'view': ['admin'], 'edit': ['admin']},
            'validations': {'pattern': {'pattern': '^[0-9a-f]{32}$'}}})
    put('/users/profile', profile)
    secret = secrets.token_hex(32)
    client_id = 'platform-enrollment-provisioner'
    status, _ = request('POST', realm + '/clients', admin, {
        'clientId': client_id, 'protocol': 'openid-connect', 'enabled': True,
        'publicClient': False, 'clientAuthenticatorType': 'client-secret', 'secret': secret,
        'standardFlowEnabled': False, 'implicitFlowEnabled': False,
        'directAccessGrantsEnabled': False, 'serviceAccountsEnabled': True,
        'fullScopeAllowed': True, 'redirectUris': [], 'webOrigins': []})
    require(status == 201, 'Fixture provisioning client creation failed')

    def client_uuid(name):
        clients = admin_json('/clients?' + urllib.parse.urlencode({'clientId': name}))
        require(len(clients) == 1 and clients[0]['clientId'] == name, 'Unexpected fixture client lookup')
        return clients[0]['id']

    provisioner_id = client_uuid(client_id)
    manager_id = client_uuid('realm-management')
    service_account = admin_json('/clients/' + provisioner_id + '/service-account-user')['id']
    role = admin_json('/clients/' + manager_id + '/roles/manage-users')
    status, _ = request('POST', realm + '/users/' + service_account + '/role-mappings/clients/' + manager_id,
                        admin, [role])
    require(status == 204, 'Fixture provisioning role assignment failed')
    status, payload = request('POST', '/realms/business/protocol/openid-connect/token', fields={
        'grant_type': 'client_credentials', 'client_id': client_id, 'client_secret': secret}, form=True)
    require(status == 200, 'Fixture service account authentication failed')
    unscoped_token = json.loads(payload)['access_token']
    status, _ = request('GET', realm + '/users?username=enroll-&max=2', unscoped_token)
    require(status == 401, 'Admin API accepted a service token without the dedicated scope')

    # Keycloak 26.8.2+ requires the built-in kc-admin-api scope AND its
    # mapped Admin REST audience. Assign it only to this fixture client;
    # never disable the provider's audience check.
    scopes = [s for s in admin_json('/client-scopes') if s.get('name') == 'kc-admin-api']
    require(len(scopes) == 1, 'Missing built-in Admin API client scope')
    status, _ = request('PUT', realm + '/clients/' + provisioner_id + '/optional-client-scopes/' + scopes[0]['id'], admin)
    require(status == 204, 'Fixture Admin API scope assignment failed')
    status, payload = request('POST', '/realms/business/protocol/openid-connect/token', fields={
        'grant_type': 'client_credentials', 'client_id': client_id, 'client_secret': secret,
        'scope': 'kc-admin-api'}, form=True)
    require(status == 200, 'Scoped service account authentication failed')
    service_token = json.loads(payload)['access_token']
    part = service_token.split('.')[1]
    claims = json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
    audience = claims.get('aud', [])
    if isinstance(audience, str):
        audience = [audience]
    require('kc-admin-api' in claims.get('scope', '').split() and base + realm in audience,
            'Missing explicit Admin API scope or audience')
    print('PASS: Admin API requires dedicated scope and matching audience; unscoped service token denied', flush=True)
    status, _ = request('GET', '/admin/realms/platform-admin/users?max=1', service_token)
    require(status in (401, 403), 'Provisioning service crossed admin realm boundary')
    status, _ = request('GET', realm + '/clients?max=1', service_token)
    require(status in (401, 403), 'Provisioning service unexpectedly manages clients')
    status, payload = request('GET', realm + '/users?username=enroll-&max=2', service_token)
    require(status == 200 and json.loads(payload) == [], 'Fixture service user lookup failed: HTTP ' + str(status))
    print('PASS: disposable provisioning service can query users but cannot read central admin users or client registry', flush=True)

    def reserved_users():
        return admin_json('/users?username=enroll-&max=100')

    before = reserved_users()
    require(not before, 'Unexpected pre-existing reserved users')
    result = subprocess.run(
        ['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
         '-c', 'Release', '--no-build', '--no-restore', '--', 'provision-enrollment'],
        cwd=root, env=dict(os.environ, PROBE_AUTHORITY=base + '/realms/business',
                           PROBE_PROVISIONING_SECRET=secret),
        capture_output=True, text=True, timeout=120)
    if result.returncode:
        # Fixed allowlisted diagnostics only, never raw provider responses or tokens.
        import re
        match = re.search(r'Disabled provider creation failed: (Disabled|Conflict|Unavailable) stage=([a-z-]+) status=(\d{1,3})', result.stderr)
        detail = ': ' + match[1] + ' stage=' + match[2] + ' status=' + match[3] if match else ''
        raise RuntimeError('Live provider provisioning probe failed' + detail)
    for marker in (
        'PASS: actual disabled provider provisioning, no credentials, exact retry, conflicting ownership denial, independent scope and concurrent convergence',
        'PASS: invalid provisioning reservation and confidential credential denied'):
        require(marker in result.stdout, 'Missing provider provisioning evidence')
        print(marker, flush=True)
    users = reserved_users()
    require(len(users) == 3 and len({u['id'] for u in users}) == 3, 'Unexpected reserved account count')
    for user in users:
        require(user.get('enabled') is False and user['username'].startswith('enroll-'),
                'Provisioned user is not disabled')
        require(not admin_json('/users/' + user['id'] + '/credentials'), 'Unexpected provisioned credentials')
    print('PASS: three distinct reserved disabled provider accounts, no credentials or duplicate from retry', flush=True)
