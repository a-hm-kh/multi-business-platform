"""Actual Keycloak action-email dispatch to an isolated SMTP capture service."""
import json
import html
import http.cookiejar
from html.parser import HTMLParser
import re
import time
import os
import secrets
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from live_identity_login import browser_login, require, NoRedirect, LoginForm
from live_session_fixture import control_fixture


def verify_recovery_dispatch(base, root, metadata, bootstrap_password, user, password, subject, mailbox, introspection_secret,
                             owner_otp=None, existing_secret=None, administrator=None):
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
    admin_mode = administrator is not None
    realm_name = 'platform-admin' if admin_mode else 'business'
    require(metadata['issuer'] == base + '/realms/' + realm_name, 'Unexpected recovery realm')
    realm = '/admin/realms/' + realm_name
    native_client = 'platform-admin-native' if admin_mode else 'business-native'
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
    # The imported password fixture may omit createdDate. For actual
    # verified recovery start, establish a real pre-existing password in
    # disposable setup only, preserving the separately imported OTP.
    if admin_mode:
        old_credentials = read(realm + '/users/' + subject + '/credentials')
        old_otp = [c['id'] for c in old_credentials if c.get('type') == 'otp']
        require(len(old_otp) == 1, 'Expected independent administrator OTP')
        require(request('PUT', realm + '/users/' + subject + '/reset-password', bootstrap,
                        {'type': 'password', 'value': password, 'temporary': False})[0] == 204,
                'Disposable administrator baseline password initialization failed')
        after_credentials = read(realm + '/users/' + subject + '/credentials')
        require([c['id'] for c in after_credentials if c.get('type') == 'otp'] == old_otp
                and any(c.get('type') == 'password' and isinstance(c.get('createdDate'), int) and c['createdDate'] > 0
                        for c in after_credentials), 'Baseline credential timestamp or OTP preservation missing')
    credentials = [c for c in read(realm + '/users/' + subject + '/credentials') if c.get('type') == 'password']
    require(len(credentials) == 1, 'Expected one existing password credential')
    baseline = credentials[0]['id']
    secret = existing_secret
    if secret is None:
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
    if admin_mode:
        target_otp, operator_user, operator_password, operator_subject, operator_otp = administrator
        _, _, tokens = browser_login(metadata, base, user, password, otp_secret=target_otp,
                                     client_id=native_client, requested_acr='1')
        _, _, operator = browser_login(metadata, base, operator_user, operator_password, otp_secret=operator_otp,
                                       client_id=native_client, requested_acr='1')
        fixture = control_fixture(root, metadata['issuer'], subject, tokens['access_token'],
                                  recovery_admin=(email, operator_subject))
    else:
        target_otp = owner_otp
        _, _, tokens = browser_login(metadata, base, user, password, requested_acr='1' if owner_otp else None)
        fixture = control_fixture(root, metadata['issuer'], subject, tokens['access_token'],
                                  recovery_dispatch=(baseline, email), recovery_owner=owner_otp is not None)
    with fixture as values:
        db, state = values[:2]
        begin_recovery = values[2] if not admin_mode else None
        # Actual bearer verification, provider liveness and dedicated DB
        # capabilities are exercised through the application adapters.
        def complete_probe(stage, access, id_token):
            result = subprocess.run(['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
                '-c', 'Release', '--no-build', '--no-restore', '--', 'administrator-recovery' if admin_mode else 'recovery-completion'],
                cwd=root, env=dict(os.environ, **db, PROBE_AUTHORITY=metadata['issuer'],
                    PROBE_RECOVERY_OPERATOR_ACCESS=operator['access_token'] if admin_mode and stage == 'start' else '',
                    PROBE_RECOVERY_PROVIDER_SECRET=secret, PROBE_INTROSPECTION_SECRET=introspection_secret,
                    PROBE_RECOVERY_STAGE=stage, PROBE_RECOVERY_ACCESS=access,
                    PROBE_RECOVERY_ID_TOKEN=id_token), capture_output=True, text=True, timeout=90)
            if result.returncode:
                match = re.search(r'(?:Recovery probe|Admin recovery probe) (/[a-z-]+) HTTP (\d{3}) expected (\d{3})', result.stderr)
                detail = ('; ' + match[1] + ' HTTP ' + match[2] + ' expected ' + match[3]) if match else ''
                raise RuntimeError('Recovery completion probe failed at ' + stage + detail)
            require(result.stdout.strip() == ('PASS: administrator recovery ' if admin_mode else 'PASS: recovery completion ') + stage,
                    'Missing recovery completion evidence')
            print(result.stdout.strip(), flush=True)

        if admin_mode:
            complete_probe('start', tokens['access_token'], tokens['id_token'])
        elif owner_otp is not None:
            # Fresh signed MFA after the server-owned designation. Wait for
            # a different TOTP counter from earlier owner fixture logins.
            time.sleep(31)
            _, _, tokens = browser_login(metadata, base, user, password, otp_secret=owner_otp)
            complete_probe('owner-before', tokens['access_token'], tokens['id_token'])
            require(state() == '0|0|0|1', 'Original owner MFA session not established')
            begin_recovery()
        # Actual separate maintenance process receives no case ID. The
        # dedicated fixture DB login cannot invoke the manual claim function.
        def probe(expected):
            result = subprocess.run(['dotnet', 'run', '--project', str(root / 'apps/backend/Platform.Api'),
                '-c', 'Release', '--no-build', '--no-restore', '--no-launch-profile', '--', '--identity-maintenance-once'],
                cwd=root, env=dict(os.environ, DOTNET_ENVIRONMENT='Development', ASPNETCORE_ENVIRONMENT='Development',
                    SHIFT_IDENTITY_MAINTENANCE_ENABLED='1', SHIFT_IDENTITY_MAINTENANCE_KIND='recovery-dispatch',
                    SHIFT_IDENTITY_MAINTENANCE_CONNECTION=db['PROBE_RECOVERY_DISPATCH_CONNECTION'],
                    SHIFT_IDENTITY_MAINTENANCE_AUTHORITY=metadata['issuer'],
                    SHIFT_IDENTITY_MAINTENANCE_PROVIDER_SECRET=secret),
                capture_output=True, text=True, timeout=90)
            require(result.returncode == 0 and result.stdout.strip() == expected, 'Unexpected queued recovery dispatch outcome')
        require(state() == '0|0|0|0', 'Recovery did not block original local session')
        probe('maintenance completed=1 pending=0 limit=0')
        require(state() == '1|1|0|0', 'Provider recovery dispatch not recorded')
        with opener.open(mailbox + '/provider-recovery', timeout=10) as response:
            received = json.loads(response.read(65536))
        require(received.get('recipient') == email and 'login-actions/action-token' in received.get('body', ''),
                'Expected provider-owned action link in exact fixture recipient mailbox')
        probe('maintenance completed=0 pending=0 limit=0')
        try:
            opener.open(mailbox + '/provider-recovery', timeout=10)
        except urllib.error.HTTPError as error:
            require(error.code == 404, 'Unexpected recovery mailbox replay response')
        else:
            raise RuntimeError('Recovery action email dispatched twice')
        print('PASS: real Keycloak password-update action link received by isolated SMTP mailbox; exact replay denied', flush=True)
        print('PASS: separate recovery maintenance process selected realm-scoped case without caller ID and refused duplicate dispatch', flush=True)
        complete_probe('pending', tokens['access_token'], tokens['id_token'])
        require(state() == '1|1|0|0', 'Pending recovery unexpectedly completed')
        # Redeem the captured provider action link in a separate disposable
        # browser. Never log the link, password, HTML or redirect URLs.
        replacement_password = secrets.token_hex(32)
        redeem_action(base, received['body'], replacement_password, realm_name)
        time.sleep(1.2)  # signed auth_time has one-second resolution
        try:
            browser_login(metadata, base, user, password, client_id=native_client)
        except RuntimeError as error:
            require('invalid_credentials' in str(error), 'Old password failure was not invalid credentials')
        else:
            raise RuntimeError('Old password accepted after provider recovery')
        if owner_otp is not None:
            _, _, password_only = browser_login(metadata, base, user, replacement_password, requested_acr='1')
            complete_probe('owner-low', password_only['access_token'], password_only['id_token'])
            require(state() == '1|1|0|0', 'Password-only owner recovered without MFA')
            # Keycloak rejects reused TOTP counters. Do not relax provider OTP policy.
            time.sleep(31)
        if admin_mode:
            # Provider minimum ACR itself must refuse a password-only login.
            try:
                browser_login(metadata, base, user, replacement_password, client_id=native_client, requested_acr='1')
            except RuntimeError as error:
                require('otp_form' in str(error), 'Administrator password-only login did not demand OTP')
            else:
                raise RuntimeError('Administrator password-only login unexpectedly issued tokens')
            time.sleep(31)
        _, _, recovered = browser_login(metadata, base, user, replacement_password, otp_secret=target_otp,
                                        client_id=native_client)
        complete_probe('complete', recovered['access_token'], recovered['id_token'])
        require(state() == '1|1|1|0', 'Completion failed or reused the completing token')
        time.sleep(31 if target_otp is not None else 1.2)
        _, _, fresh = browser_login(metadata, base, user, replacement_password, otp_secret=target_otp,
                                    client_id=native_client)
        complete_probe('fresh', fresh['access_token'], fresh['id_token'])
        require(state() == '1|1|1|1', 'Fresh login failed after recovery')
        print('PASS: actual recovery action link password replacement, old password denial and fresh sign-in', flush=True)
    # Private in-memory fixture configuration, never printed or persisted.
    return secret


def redeem_action(base, body, password, realm_name='business'):
    require(realm_name in ('business', 'platform-admin'), 'Unexpected recovery action realm')
    realm_path = '/realms/' + realm_name + '/login-actions/'
    def allowed(url):
        parsed = urllib.parse.urlsplit(url)
        origin = urllib.parse.urlsplit(base)
        return parsed.scheme == origin.scheme and parsed.netloc == origin.netloc and not parsed.fragment and (
            parsed.path == realm_path + 'action-token' or parsed.path == realm_path + 'required-action')
    links = [html.unescape(x) for x in re.findall(r'https?://[^\s<>"]+', body)]
    links = list(dict.fromkeys(x for x in links if allowed(x) and urllib.parse.urlsplit(x).path.endswith('/action-token')))
    require(len(links) == 1, 'Expected exactly one provider recovery action link')
    cookies = http.cookiejar.CookieJar(policy=http.cookiejar.DefaultCookiePolicy(secure_protocols=('https', 'wss', 'http')))
    browser = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                         urllib.request.HTTPCookieProcessor(cookies))
    class Links(HTMLParser):
        def __init__(self):
            super().__init__()
            self.items = []
        def handle_starttag(self, tag, attrs):
            if tag == 'a' and dict(attrs).get('href'):
                value = urllib.parse.urljoin(base, dict(attrs)['href'])
                if allowed(value):
                    self.items.append(value)

    def visit(url, fields=None):
        require(allowed(url), 'Unexpected provider action origin')
        data = urllib.parse.urlencode(fields).encode('ascii') if fields is not None else None
        try:
            response = browser.open(urllib.request.Request(url, data=data,
                headers={'Origin': base} if data is not None else {}), timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        except (urllib.error.URLError, OSError, ValueError):
            raise RuntimeError('Provider recovery action transport failed') from None
        with response:
            payload = response.read(262145)
            require(len(payload) <= 262144, 'Provider recovery action response too large')
            return response.status, payload, response.headers

    url = links[0]
    for _ in range(6):
        status, page, headers = visit(url)
        if status in (302, 303):
            url = urllib.parse.urljoin(base, headers.get('Location', ''))
            continue
        require(status == 200, 'Provider recovery action page unavailable: HTTP ' + str(status))
        form = LoginForm('kc-passwd-update-form')
        form.feed(page.decode('utf-8'))
        if form.action:
            status, _, _ = visit(urllib.parse.urljoin(base, form.action),
                dict(form.hidden, **{'password-new': password, 'password-confirm': password}))
            require(status in (200, 302, 303), 'Provider password update failed: HTTP ' + str(status))
            return
        proceed = Links()
        proceed.feed(page.decode('utf-8'))
        options = list(dict.fromkeys(x for x in proceed.items if x != url))
        require(len(options) == 1, 'Provider recovery confirmation link unavailable')
        url = options[0]
    raise RuntimeError('Provider recovery action exceeded expected steps')
