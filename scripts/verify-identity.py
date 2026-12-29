#!/usr/bin/env python3
"""Disposable Keycloak development integration gate. Never use production data."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from live_identity_login import verify_live_login, verify_live_enrollment, browser_login
from provider_renewal_boundary import verify_provider_boundary
from live_provider_logout import verify_live_logout
from enrollment_mfa_fixture import configure_mfa_fixture, add_fixture_otp
from provider_enrollment_fixture import verify_provider_provisioning

ROOT = Path(__file__).resolve().parents[1]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def http(url, fields=None):
    data = None if fields is None else urllib.parse.urlencode(fields).encode('ascii')
    request = urllib.request.Request(url, data=data)
    try:
        response = HTTP.open(request, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        return response.status, response.read(), response.headers


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def wait_json(url, timeout=180):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            status, body, _ = http(url)
            if status == 200:
                return json.loads(body)
        except (OSError, ValueError):
            pass
        time.sleep(2)
    raise RuntimeError('Identity endpoint did not become ready')


def auth_request(endpoint, fields):
    return http(endpoint + '?' + urllib.parse.urlencode(fields))


def is_oauth_error(status, headers):
    if status == 400:
        return True
    if status in (302, 303):
        target = urllib.parse.urlsplit(headers.get('Location', ''))
        return 'error' in urllib.parse.parse_qs(target.query)
    return False


def main():
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('COMPOSE_', 'IDENTITY_'))}
    passwords = {name: secrets.token_hex(32) for name in
                 ('IDENTITY_BOOTSTRAP_PASSWORD', 'IDENTITY_DB_PASSWORD', 'IDENTITY_ADMIN_PASSWORD')}
    env.update(passwords)
    # Reserve two distinct local ports before choosing them.
    with socket.socket() as a, socket.socket() as b:
        a.bind(('127.0.0.1', 0))
        b.bind(('127.0.0.1', 0))
        env['IDENTITY_HTTP_PORT'] = str(a.getsockname()[1])
        env['IDENTITY_HEALTH_PORT'] = str(b.getsockname()[1])
    base = 'http://127.0.0.1:' + env['IDENTITY_HTTP_PORT']
    health = 'http://127.0.0.1:' + env['IDENTITY_HEALTH_PORT']
    project = 'identityverify' + uuid.uuid4().hex[:12]
    # Do not let a local .env or existing Compose project affect this gate.
    with tempfile.TemporaryDirectory(prefix='identityverify-') as tmp:
        work = Path(tmp)
        shutil.copy2(ROOT / 'compose.identity.yaml', work)
        shutil.copytree(ROOT / 'infrastructure/keycloak', work / 'infrastructure/keycloak')
        fixture_path = work / 'infrastructure/keycloak/realms/business-realm.json'
        fixture = json.loads(fixture_path.read_text(encoding='utf-8'))
        subject = str(uuid.uuid4())
        username = 'fixture-' + uuid.uuid4().hex[:12]
        password = secrets.token_hex(32)
        fixture['users'] = [{'id': subject, 'username': username, 'enabled': True,
                             'email': username + '@example.invalid', 'emailVerified': True,
                             'firstName': 'Integration', 'lastName': 'Fixture',
                             'requiredActions': [], 'credentials': [{'type': 'password', 'value': password, 'temporary': False}]}]
        # Same contact email, distinct provider subjects and credentials; no global identity linking.
        second_subject = str(uuid.uuid4())
        second_user = 'fixture-' + uuid.uuid4().hex[:12]
        second_password = secrets.token_hex(32)
        fixture['users'].append(dict(fixture['users'][0], id=second_subject, username=second_user,
                                     credentials=[{'type': 'password', 'value': second_password, 'temporary': False}]))
        # Backchannel URL exists only in this temporary realm import. The
        # receiver is disposable, memory-only and publishes only to loopback.
        native = next(client for client in fixture['clients'] if client['clientId'] == 'business-native')
        native['attributes']['backchannel.logout.url'] = 'http://logout-receiver:8080/backchannel'
        native['attributes']['backchannel.logout.session.required'] = 'true'
        # Confidential resource-server client for introspection only; its ID
        # matches the existing access-token audience. No login or token grants.
        introspection_secret = secrets.token_hex(32)
        fixture['clients'].append({
            'clientId': 'platform-business-api', 'enabled': True, 'protocol': 'openid-connect',
            'publicClient': False, 'clientAuthenticatorType': 'client-secret',
            'secret': introspection_secret, 'standardFlowEnabled': False,
            'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False,
            'serviceAccountsEnabled': False, 'fullScopeAllowed': False,
            'redirectUris': [], 'webOrigins': []
        })
        # Apply the MFA flow after copying the independent renewal realm below.
        # A separate, disposable realm accelerates the real absolute timeout.
        # Neither the business realm nor deployed configuration is modified.
        renewal_subject = str(uuid.uuid4())
        renewal_user = 'renewal-' + uuid.uuid4().hex[:12]
        renewal_password = secrets.token_hex(32)
        renewal = json.loads(json.dumps(fixture))
        renewal.update(realm='renewal-fixture', ssoSessionIdleTimeout=45,
                       ssoSessionMaxLifespan=45, clientSessionIdleTimeout=45,
                       clientSessionMaxLifespan=45)
        renewal['clients'] = [c for c in renewal['clients'] if c['clientId'] != 'platform-business-api']
        for client in renewal['clients']:
            client.get('attributes', {}).pop('backchannel.logout.url', None)
            client.get('attributes', {}).pop('backchannel.logout.session.required', None)
        renewal['users'] = [dict(fixture['users'][0], id=renewal_subject, username=renewal_user,
                                 email=renewal_user + '@example.invalid',
                                 credentials=[{'type': 'password', 'value': renewal_password, 'temporary': False}])]
        (fixture_path.parent / 'renewal-fixture-realm.json').write_text(json.dumps(renewal), encoding='utf-8')
        otp_secret = configure_mfa_fixture(fixture, fixture['users'][1])
        # Separate actor and OTP seed for coordinator acceptance. The preceding
        # enrollment test may have just consumed the current 30-second TOTP.
        coordinator_subject = str(uuid.uuid4())
        coordinator_user = 'fixture-' + uuid.uuid4().hex[:12]
        coordinator_password = secrets.token_hex(32)
        coordinator_actor = dict(fixture['users'][0], id=coordinator_subject, username=coordinator_user,
                                 email=coordinator_user + '@example.invalid',
                                 credentials=[{'type': 'password', 'value': coordinator_password, 'temporary': False}])
        coordinator_otp = add_fixture_otp(coordinator_actor)
        fixture['users'].append(coordinator_actor)
        witness_subject = str(uuid.uuid4())
        witness_user = 'fixture-' + uuid.uuid4().hex[:12]
        witness_password = secrets.token_hex(32)
        witness_actor = dict(fixture['users'][0], id=witness_subject, username=witness_user,
                             email=witness_user + '@example.invalid',
                             credentials=[{'type': 'password', 'value': witness_password, 'temporary': False}])
        witness_otp = add_fixture_otp(witness_actor)
        fixture['users'].append(witness_actor)
        owner_subject = str(uuid.uuid4())
        owner_user = 'owner-fixture-' + uuid.uuid4().hex[:12]
        owner_password = secrets.token_hex(32)
        owner_actor = dict(fixture['users'][0], id=owner_subject, username=owner_user,
                           email=owner_user + '@example.invalid',
                           credentials=[{'type': 'password', 'value': owner_password, 'temporary': False}])
        owner_otp = add_fixture_otp(owner_actor)
        fixture['users'].append(owner_actor)
        # Give the blocking security-event workflow its own disposable
        # identity. Its actual password replacement must not mutate an
        # account used later by the enrollment/contact/recovery regression.
        event_subject = str(uuid.uuid4())
        event_user = 'event-fixture-' + uuid.uuid4().hex[:12]
        event_password = secrets.token_hex(32)
        fixture['users'].append(dict(fixture['users'][0], id=event_subject, username=event_user,
                                     email=event_user + '@example.invalid',
                                     credentials=[{'type': 'password', 'value': event_password, 'temporary': False}]))
        fixture_path.write_text(json.dumps(fixture), encoding='utf-8')
        # Actual admin realm, disposable import only. Keep the native client
        # disabled until the existing disabled-client assertion has passed.
        admin_path = fixture_path.parent / 'platform-admin-realm.json'
        admin_fixture = json.loads(admin_path.read_text(encoding='utf-8'))
        admin_subject = str(uuid.uuid4())
        admin_user = 'admin-fixture-' + uuid.uuid4().hex[:12]
        admin_password = secrets.token_hex(32)
        admin_actor = dict(fixture['users'][0], id=admin_subject, username=admin_user,
                           email=admin_user + '@example.invalid',
                           credentials=[{'type': 'password', 'value': admin_password, 'temporary': False}])
        admin_otp = configure_mfa_fixture(admin_fixture, admin_actor)
        recovery_admin_subject = str(uuid.uuid4())
        recovery_admin_user = 'recover-admin-fixture-' + uuid.uuid4().hex[:12]
        recovery_admin_password = secrets.token_hex(32)
        recovery_admin_actor = dict(fixture['users'][0], id=recovery_admin_subject, username=recovery_admin_user,
                                    email=recovery_admin_user + '@example.invalid',
                                    credentials=[{'type': 'password', 'value': recovery_admin_password, 'temporary': False}])
        recovery_admin_otp = add_fixture_otp(recovery_admin_actor)
        admin_fixture['users'] = [admin_actor, recovery_admin_actor]
        admin_native = admin_fixture['clients'][0]
        require(admin_native['enabled'] is False, 'Checked-in admin client must remain disabled')
        admin_native['attributes']['backchannel.logout.url'] = 'http://logout-receiver:8080/admin-backchannel'
        admin_native['attributes']['backchannel.logout.session.required'] = 'true'
        admin_native['protocolMappers'] = [{
            'name': 'admin-api-audience', 'protocol': 'openid-connect',
            'protocolMapper': 'oidc-audience-mapper', 'consentRequired': False,
            'config': {'included.custom.audience': 'platform-admin-api',
                       'id.token.claim': 'false', 'access.token.claim': 'true'}
        }]
        admin_introspection_secret = secrets.token_hex(32)
        admin_fixture['clients'].append({
            'clientId': 'platform-admin-api', 'enabled': True, 'protocol': 'openid-connect',
            'publicClient': False, 'clientAuthenticatorType': 'client-secret',
            'secret': admin_introspection_secret, 'standardFlowEnabled': False,
            'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False,
            'serviceAccountsEnabled': False, 'fullScopeAllowed': False,
            'redirectUris': [], 'webOrigins': []
        })
        admin_path.write_text(json.dumps(admin_fixture), encoding='utf-8')
        shutil.copy2(ROOT / 'tests/identity-fixtures/logout_receiver.py', work)
        shutil.copy2(ROOT / 'scripts/security_mail_capture.py', work)
        override = work / 'logout.override.yaml'
        override.write_text("""services:
  recovery-mail:
    image: python:3.13-slim
    command: ["python", "-B", "/fixture/mail.py"]
    user: "65534:65534"
    read_only: true
    volumes:
      - ./security_mail_capture.py:/fixture/mail.py:ro
    ports:
      - "127.0.0.1::8080"
    networks: [identity-front]
    security_opt: [no-new-privileges:true]
    cap_drop: [ALL]
  logout-receiver:
    image: python:3.13-slim
    command: ["python", "-B", "/fixture/receiver.py"]
    user: "65534:65534"
    read_only: true
    volumes:
      - ./logout_receiver.py:/fixture/receiver.py:ro
    ports:
      - "127.0.0.1::8080"
    networks: [identity-front]
    security_opt: [no-new-privileges:true]
    cap_drop: [ALL]
""", encoding='utf-8')
        empty_env = work / 'empty.env'
        empty_env.touch()
        prefix = ['docker', 'compose', '--env-file', str(empty_env), '-p', project,
                  '-f', str(work / 'compose.identity.yaml'), '-f', str(override)]

        def run(*args, timeout=180, check=True):
            result = subprocess.run([*prefix, *args], cwd=ROOT, env=env,
                                    capture_output=True, text=True, timeout=timeout)
            if check and result.returncode:
                error = result.stderr
                for secret in [*passwords.values(), password, second_password, renewal_password, introspection_secret, otp_secret,
                               coordinator_password, coordinator_otp, witness_password, witness_otp, admin_password, admin_otp, admin_introspection_secret, owner_password, owner_otp, recovery_admin_password, recovery_admin_otp, event_password]:
                    error = error.replace(secret, '[REDACTED]')
                raise RuntimeError('Compose command failed: ' + args[0] + '\n' + error[-3000:])
            return result

        endpoint = env.get('DOCKER_HOST') if not env.get('DOCKER_CONTEXT') else None
        if not endpoint:
            result = subprocess.run(['docker', 'context', 'inspect', '--format',
                                     '{{.Endpoints.docker.Host}}'], env=env,
                                    capture_output=True, text=True, timeout=15, check=True)
            endpoint = result.stdout.strip()
        require(endpoint.startswith(('unix://', 'npipe://')), 'Use a local Docker Engine')
        started = False
        try:
            run('config', '--quiet')
            started = True
            run('up', '-d', timeout=600)
            try:
                ready = wait_json(health + '/health/ready')
            except RuntimeError:
                # Report only fixed diagnostic categories, never raw provider
                # logs, import JSON, credential values, or connection strings.
                result = run('logs', '--no-color', '--tail', '200', 'keycloak', 'identity-db', check=False)
                output = (result.stdout + result.stderr).lower()
                markers = [label for label, pattern in (
                    ('credential_id_length', 'value too long for type character varying(36)'),
                    ('constraint_violation', 'constraintviolationexception'),
                    ('realm_import_failure', 'failed to import'),
                    ('startup_failure', 'failed to start'),
                    ('database_connection_failure', 'connection refused'),
                    ('out_of_memory', 'outofmemoryerror'),
                    ('port_conflict', 'address already in use')
                ) if pattern in output]
                print('Identity startup diagnostic categories: ' + (', '.join(markers) or 'none matched'), flush=True)
                raise
            require(ready.get('status') == 'UP', 'Keycloak readiness failed')
            business = wait_json(base + '/realms/business/.well-known/openid-configuration')
            admin = wait_json(base + '/realms/platform-admin/.well-known/openid-configuration')
            for name, metadata in [('business', business), ('platform-admin', admin)]:
                require(metadata['issuer'] == base + '/realms/' + name, 'Unexpected issuer')
                require('S256' in metadata['code_challenge_methods_supported'], 'PKCE S256 unavailable')
                jwks = wait_json(metadata['jwks_uri'])
                require(any(k.get('kid') and k.get('use') == 'sig' for k in jwks['keys']),
                        'Signing keys unavailable')
            require(business['issuer'] != admin['issuer'], 'Issuers are not separated')
            print('PASS: independent realms, readiness, OIDC discovery and signing keys')

            verifier = secrets.token_urlsafe(48)
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode('ascii')).digest()).decode('ascii').rstrip('=')
            fields = {'client_id': 'business-native', 'response_type': 'code',
                      'scope': 'openid', 'redirect_uri': 'http://127.0.0.1:49152/callback',
                      'state': secrets.token_urlsafe(24), 'nonce': secrets.token_urlsafe(24),
                      'code_challenge': challenge, 'code_challenge_method': 'S256'}
            status, body, _ = auth_request(business['authorization_endpoint'], fields)
            require(status == 200 and b'username' in body and b'password' in body,
                    'Valid PKCE authorization did not reach login')
            missing = {k: v for k, v in fields.items() if not k.startswith('code_challenge')}
            status, _, headers = auth_request(business['authorization_endpoint'], missing)
            require(is_oauth_error(status, headers), 'Missing PKCE unexpectedly accepted')
            status, _, headers = auth_request(business['authorization_endpoint'],
                                              dict(fields, code_challenge_method='plain'))
            require(is_oauth_error(status, headers), 'Plain PKCE unexpectedly accepted')
            status, _, headers = auth_request(business['authorization_endpoint'],
                                              dict(fields, redirect_uri='https://invalid.example/callback'))
            require(status == 400 and not headers.get('Location'), 'Unregistered redirect accepted')
            status, _, headers = auth_request(admin['authorization_endpoint'],
                                              dict(fields, client_id='platform-admin-native'))
            require(is_oauth_error(status, headers), 'Unverified admin login client enabled')
            status, body, _ = http(business['token_endpoint'],
                                   {'grant_type': 'password', 'client_id': 'business-native',
                                    'username': 'nonexistent-test-user', 'password': secrets.token_hex(24)})
            require(status in (400, 401) and json.loads(body).get('error') == 'unauthorized_client',
                    'Password grant was not denied')
            print('PASS: PKCE required, exact redirect, admin client disabled, password grant denied')

            result = run('exec', '-T', 'identity-db', 'sh', '-ec',
                         'export PGPASSWORD="$IDENTITY_DB_PASSWORD"; exec psql -X -h 127.0.0.1 -U keycloak_runtime -d platform_identity -v ON_ERROR_STOP=1 -Atc "SELECT rolsuper,rolcreatedb,rolcreaterole,rolbypassrls FROM pg_roles WHERE rolname=current_user"')
            require(result.stdout.strip() == 'f|f|f|f', 'Keycloak DB role has excessive privileges')
            result = run('exec', '-T', 'identity-db', 'sh', '-ec',
                         'export PGPASSWORD="$IDENTITY_DB_PASSWORD"; exec psql -X -h 127.0.0.1 -U keycloak_runtime -d postgres -Atc "SELECT 1"', check=False)
            require(result.returncode != 0 and 'permission denied' in result.stderr.lower(),
                    'Keycloak role unexpectedly accessed maintenance DB')
            print('PASS: dedicated database and non-superuser identity role')
            verify_live_login(business, base, username, password, subject, ROOT)
            verify_live_login(business, base, second_user, second_password, second_subject, ROOT, suspend_instead=True)
            print('PASS: independent provider subjects and credentials with the same contact email; suspended account denied')
            renewal_metadata = wait_json(base + '/realms/renewal-fixture/.well-known/openid-configuration')
            verify_provider_boundary(renewal_metadata, base, renewal_user, renewal_password, renewal_subject)
            address = run('port', 'logout-receiver', '8080').stdout.strip()
            host, port = address.rsplit(':', 1)
            require(host == '127.0.0.1' and port.isdecimal(), 'Unexpected logout receiver binding')
            verify_live_logout(business, base, username, password, subject, ROOT, 'http://' + address, introspection_secret)
            # Run the known blocking real event gate before the lengthy
            # enrollment and recovery workflows, but after the dedicated
            # backchannel receiver gate, to preserve its queue isolation.
            # The complete regression still follows on success.
            mail_address = run('port', 'recovery-mail', '8080').stdout.strip()
            require(mail_address.startswith('127.0.0.1:') and mail_address.rsplit(':', 1)[1].isdecimal(), 'Unexpected recovery mail binding')
            from provider_security_event_fixture import verify_provider_security_event
            verify_provider_security_event(base, ROOT, business, passwords['IDENTITY_ADMIN_PASSWORD'],
                                           event_user, event_password, event_subject, username, password,
                                           'http://' + mail_address)
            # The enrollment logout emits another backchannel event; run it
            # after the dedicated receiver test so its queue cannot contaminate that test.
            verify_live_enrollment(business, base, username, password, subject, second_user, second_password, ROOT, introspection_secret, otp_secret)
            verify_provider_provisioning(base, passwords['IDENTITY_ADMIN_PASSWORD'], ROOT, business,
                                         coordinator_user, coordinator_password, coordinator_subject,
                                         coordinator_otp, introspection_secret, witness_user, witness_password,
                                         witness_subject, witness_otp)
            # Only the disposable realm is changed. Issue a real low-assurance
            # token to prove the API rejects it, then enforce provider minimum MFA.
            from admin_identity_fixture import verify_admin_identity
            verify_admin_identity(base, passwords['IDENTITY_ADMIN_PASSWORD'], ROOT, admin, business,
                                  admin_user, admin_password, admin_subject, admin_otp, username, password, admin_introspection_secret,
                                  'http://' + address)
            from owner_identity_fixture import verify_owner_identity
            verify_owner_identity(base, ROOT, business, owner_user, owner_password, owner_subject, owner_otp,
                                  username, password, introspection_secret)
            from notification_identity_fixture import verify_security_notification
            verify_security_notification(base, ROOT, business, username, password, subject)
            from contact_proof_fixture import verify_initial_contact_proof
            verify_initial_contact_proof(base, ROOT, business, username, password, subject,
                                         second_user, second_password, username + '@example.invalid', introspection_secret,
                                         admin, admin_user, admin_password, admin_otp, admin_introspection_secret,
                                         passwords['IDENTITY_ADMIN_PASSWORD'])
            from recovery_dispatch_fixture import verify_recovery_dispatch
            recovery_secret = verify_recovery_dispatch(base, ROOT, business, passwords['IDENTITY_ADMIN_PASSWORD'],
                                     username, password, subject, 'http://' + mail_address, introspection_secret)
            verify_recovery_dispatch(base, ROOT, business, passwords['IDENTITY_ADMIN_PASSWORD'],
                                     owner_user, owner_password, owner_subject, 'http://' + mail_address, introspection_secret,
                                     owner_otp=owner_otp, existing_secret=recovery_secret)
            from administrator_recovery_fixture import verify_administrator_recovery
            verify_administrator_recovery(base, ROOT, admin, passwords['IDENTITY_ADMIN_PASSWORD'],
                                          recovery_admin_user, recovery_admin_password, recovery_admin_subject, recovery_admin_otp,
                                          'http://' + mail_address, admin_introspection_secret,
                                          (admin_user, admin_password, admin_subject, admin_otp))
            run('restart', 'keycloak')
            wait_json(health + '/health/ready')
            recovered = wait_json(base + '/realms/business/.well-known/openid-configuration')
            require(recovered['issuer'] == business['issuer'], 'Realm did not recover')
            print('PASS: Keycloak restart and persisted realm')
            # Same unchanged CI workflow invokes this new actual independent
            # cluster regression after the existing live provider gates.
            from independent_witness_fixture import verify_independent_witness
            verify_independent_witness(ROOT)
            from control_revision_fixture import verify_control_revision_restore
            verify_control_revision_restore(ROOT)
        finally:
            if started:
                run('down', '-v', '--remove-orphans')
                print('PASS: disposable identity environment removed')


if __name__ == '__main__':
    main()
