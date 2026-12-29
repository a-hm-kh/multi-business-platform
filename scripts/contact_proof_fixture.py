"""Actual SMTP contact possession and signed-session proof in disposable services."""
import json
import os
import re
import secrets
import time
import urllib.parse
from administrator_recovery_fixture import disposable_administrator_client
import subprocess
import urllib.request

from live_identity_login import browser_login, require
from live_session_fixture import control_fixture
from security_mail_capture import mail_capture


def verify_initial_contact_proof(base, root, metadata, user, password, subject,
                                 other_user, other_password, email, introspection_secret,
                                 admin_metadata, admin_user, admin_password, admin_otp, admin_introspection, bootstrap_password):
    # Keep the existing admin client disabled outside this explicit disposable
    # scope, and use a read-only provider service, not recovery/manage-users.
    with disposable_administrator_client(base, bootstrap_password) as (request, bootstrap):
        token = bootstrap()
        realm = '/admin/realms/business'
        secret = secrets.token_hex(32)
        def read(path):
            status, payload = request('GET', realm + path, token)
            require(status == 200, 'Contact reader fixture lookup failed')
            return json.loads(payload)
        require(request('POST', realm + '/clients', token, {
            'clientId': 'platform-contact-reader', 'protocol': 'openid-connect', 'enabled': True,
            'publicClient': False, 'clientAuthenticatorType': 'client-secret', 'secret': secret,
            'standardFlowEnabled': False, 'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False,
            'serviceAccountsEnabled': True, 'fullScopeAllowed': True, 'redirectUris': [], 'webOrigins': []})[0] == 201,
            'Disposable contact reader client creation failed')
        def client_uuid(name):
            clients = read('/clients?' + urllib.parse.urlencode({'clientId': name}))
            require(len(clients) == 1 and clients[0]['clientId'] == name, 'Unexpected contact reader client')
            return clients[0]['id']
        client, manager = client_uuid('platform-contact-reader'), client_uuid('realm-management')
        service = read('/clients/' + client + '/service-account-user')['id']
        role = read('/clients/' + manager + '/roles/view-users')
        require(request('POST', realm + '/users/' + service + '/role-mappings/clients/' + manager, token, [role])[0] == 204,
                'Disposable contact reader view role failed')
        scopes = [s for s in read('/client-scopes') if s.get('name') == 'kc-admin-api']
        require(len(scopes) == 1 and request('PUT', realm + '/clients/' + client + '/optional-client-scopes/' + scopes[0]['id'], token)[0] == 204,
                'Disposable contact reader audience scope failed')
        # Verify that this actual service cannot modify a user.
        status, payload = request('POST', '/realms/business/protocol/openid-connect/token',
            fields={'grant_type': 'client_credentials', 'client_id': 'platform-contact-reader',
                    'client_secret': secret, 'scope': 'kc-admin-api'}, form=True)
        require(status == 200, 'Contact reader service authentication failed')
        read_token = json.loads(payload)['access_token']
        require(request('PUT', realm + '/users/' + subject, read_token, {'enabled': True})[0] == 403,
                'Contact reader unexpectedly allowed provider write')
        time.sleep(31)
        _, _, actor = browser_login(admin_metadata, base, admin_user, admin_password,
                                    otp_secret=admin_otp, client_id='platform-admin-native', requested_acr='1')
        _verify_proof(base, root, metadata, user, password, subject, other_user, other_password, email,
                      introspection_secret, admin_metadata, actor, admin_introspection, secret)
    print('PASS: disposable contact approval administrator client disabled after actual verified workflow', flush=True)


def _verify_proof(base, root, metadata, user, password, subject, other_user, other_password, email,
                  introspection_secret, admin_metadata, actor, admin_introspection, reader_secret):
    _, _, tokens = browser_login(metadata, base, user, password)
    _, _, peer = browser_login(metadata, base, user, password)
    _, _, other = browser_login(metadata, base, other_user, other_password)
    with control_fixture(root, metadata['issuer'], subject, tokens['access_token'],
                         contact_proof=(email, peer['access_token'], other['access_token'], actor['access_token'], admin_metadata['issuer'])) as (config, state, grant_other, approval_state):
        def approval(stage):
            result = subprocess.run(['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
                '-c', 'Release', '--no-build', '--no-restore', '--', 'initial-contact-approval'],
                cwd=root, env=dict(os.environ, **config, PROBE_AUTHORITY=metadata['issuer'],
                    PROBE_ADMIN_AUTHORITY=admin_metadata['issuer'], PROBE_ADMIN_INTROSPECTION_SECRET=admin_introspection,
                    PROBE_CONTACT_READER_SECRET=reader_secret, PROBE_APPROVAL_ACTOR=actor['access_token'],
                    PROBE_APPROVAL_ID_TOKEN=actor['id_token'], PROBE_APPROVAL_CUSTOMER=tokens['access_token'],
                    PROBE_APPROVAL_STAGE=stage), capture_output=True, text=True, timeout=90)
            if result.returncode:
                match = re.search(r'Contact approval probe (/[a-z-]+) HTTP (\d{3}) expected (\d{3})', result.stderr)
                detail = ('; ' + match[1] + ' HTTP ' + match[2] + ' expected ' + match[3]) if match else ''
                raise RuntimeError('Actual contact approval failed at ' + stage + detail)
            require(result.stdout.strip() == 'PASS: initial contact approval ' + stage, 'Contact approval evidence missing')
            print(result.stdout.strip(), flush=True)
        require(approval_state() == '0|0|0', 'Unexpected candidate or actor session before approval')
        approval('first')
        require(approval_state() == '1|1|0', 'Scoped approval failed or prematurely verified contact')
        grant_other()
        approval('second')
        require(approval_state() == '2|1|0', 'Separate scope approval failed or prematurely verified contact')
        with mail_capture() as (port, recipient_port, messages, refused):
            def probe(stage, code=None):
                result = subprocess.run(['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
                    '-c', 'Release', '--no-build', '--no-restore', '--', 'initial-contact-proof'],
                    cwd=root, env=dict(os.environ, **config, PROBE_AUTHORITY=metadata['issuer'],
                        PROBE_INTROSPECTION_SECRET=introspection_secret, PROBE_MAIL_PORT=str(port),
                        PROBE_CONTACT_ACCESS=tokens['access_token'], PROBE_CONTACT_PEER=peer['access_token'],
                        PROBE_CONTACT_OTHER=other['access_token'], PROBE_CONTACT_ID_TOKEN=tokens['id_token'],
                        PROBE_CONTACT_STAGE=stage), input=code + '\n' if code else None,
                    capture_output=True, text=True, timeout=90)
                if result.returncode:
                    match = re.search(r'Contact proof probe (/[a-z-]+) HTTP (\d{3}) expected (\d{3})', result.stderr)
                    detail = ('; ' + match[1] + ' HTTP ' + match[2] + ' expected ' + match[3]) if match else ''
                    raise RuntimeError('Actual contact proof failed at ' + stage + detail)
                require(result.stdout.strip() == 'PASS: initial contact proof ' + stage, 'Contact proof evidence missing')
                print(result.stdout.strip(), flush=True)
            require(state() == '0|0|0|0', 'Unexpected initial contact proof state')
            probe('issue')
            require(state() == '1|1|0|0', 'SMTP transfer alone incorrectly verified contact')
            # Read the message via the distinct recipient-side HTTP service,
            # not via the application or its database. Never log the body.
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(f'http://127.0.0.1:{recipient_port}/provider-recovery', timeout=10) as response:
                received = json.loads(response.read(65536))
            match = re.search(r'Verification code: ([0-9A-F]{64})', received.get('body', ''))
            require(received.get('recipient') == email and received.get('subject') == 'SHIFT recovery contact verification'
                    and match is not None and messages.empty(), 'Expected one exact contact verification message')
            probe('confirm', match[1])
            require(state() == '1|1|1|1' and messages.empty(), 'Contact confirmation or replay evidence mismatch')
            refused.set()
            probe('refused')
            require(state() == '2|1|1|1' and messages.empty(), 'SMTP failure incorrectly established contact or resent')
            print('PASS: actual SMTP contact proof, wrong code and independent same-email subject denied; exact session confirmation and no replay', flush=True)
