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


def verify_provider_provisioning(base, bootstrap_password, root, metadata, actor_user, actor_password,
                                 actor_subject, otp_secret, introspection_secret, witness_user, witness_password, witness_subject, witness_otp):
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
    def bootstrap_token():
        status, payload = request('POST', '/realms/master/protocol/openid-connect/token', fields={
            'grant_type': 'password', 'client_id': 'admin-cli',
            'username': 'local-bootstrap', 'password': bootstrap_password}, form=True)
        require(status == 200, 'Fixture bootstrap authentication failed (HTTP ' + str(status) + ')')
        access = json.loads(payload).get('access_token')
        require(isinstance(access, str) and access, 'Fixture bootstrap token missing')
        return access
    admin = bootstrap_token()
    realm = '/admin/realms/business'

    # DEC-028: verify the actual imported realm policy, not only the JSON file.
    # An idle window equal to the absolute maximum cannot shorten the session.
    for realm_name in ('business', 'platform-admin'):
        policy_status, policy_payload = request('GET', '/admin/realms/' + realm_name, admin)
        require(policy_status == 200, 'Fixture realm policy lookup failed: HTTP ' + str(policy_status))
        policy = json.loads(policy_payload)
        require(all(policy.get(k) == 43200 for k in (
            'ssoSessionIdleTimeout', 'ssoSessionMaxLifespan',
            'clientSessionIdleTimeout', 'clientSessionMaxLifespan'))
            and policy.get('accessTokenLifespan') == 300
            and policy.get('revokeRefreshToken') is True
            and policy.get('refreshTokenMaxReuse') == 0,
            'Imported realm does not match uniform session policy')
    print('PASS: both actual imported realms enforce identical 12-hour maximum and no shorter idle window, five-minute access tokens and rotation', flush=True)

    def admin_json(path, read_token=None):
        status, payload = request('GET', realm + path, admin if read_token is None else read_token)
        require(status == 200, 'Fixture administration lookup failed: HTTP ' + str(status))
        return json.loads(payload)

    def put(path, fields):
        status, _ = request('PUT', realm + path, admin, fields)
        require(status in (200, 204), 'Fixture administration update failed: HTTP ' + str(status))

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
    def scoped_fixture_token():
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
        return service_token

    service_token = scoped_fixture_token()
    print('PASS: Admin API requires dedicated scope and matching audience; unscoped service token denied', flush=True)
    status, _ = request('GET', '/admin/realms/platform-admin/users?max=1', service_token)
    require(status in (401, 403), 'Provisioning service crossed admin realm boundary')
    status, _ = request('GET', realm + '/clients?max=1', service_token)
    require(status in (401, 403), 'Provisioning service unexpectedly manages clients')
    status, payload = request('GET', realm + '/users?username=enroll-&max=2', service_token)
    require(status == 200 and json.loads(payload) == [], 'Fixture service user lookup failed: HTTP ' + str(status))
    print('PASS: disposable provisioning service can query users but cannot read central admin users or client registry', flush=True)

    def reserved_users(read_token=None):
        return admin_json('/users?username=enroll-&max=100', read_token)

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

    # A fresh real MFA actor and password-only session of the same account.
    from live_identity_login import browser_login
    from live_session_fixture import control_fixture
    _, _, low = browser_login(metadata, base, actor_user, actor_password)
    logout, _, high = browser_login(metadata, base, actor_user, actor_password, otp_secret=otp_secret)
    def token_claims(token):
        payload = token.split('.')[1]
        return json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
    low_claims, high_claims = token_claims(low['access_token']), token_claims(high['access_token'])
    require(low_claims.get('sub') == high_claims.get('sub') == actor_subject
            and low_claims.get('sid') != high_claims.get('sid')
            and low_claims.get('acr') != 'enrollment-mfa' and high_claims.get('acr') == 'enrollment-mfa',
            'Coordinator fixture did not establish independent assurance levels')
    print('PASS: independent coordinator fixture actor with real password-only and MFA sessions', flush=True)
    with control_fixture(root, metadata['issuer'], actor_subject, high['access_token'],
                         enrollment_low_actor_token=low['access_token'],
                         with_reservation_writer=True) as (config, state, restart, cancellation_state, staging_state, credential_state, initial_write_state, handoff_state, seed_witness, witness_state, recipient_password_state, grant_enablement, enablement_state, target_login_state, grant_account_management, operations_state, suspension_state, abandoned_state, prepare_expired, seed_expired, expired_state):
        def probe(stage, marker, additional_marker=None, handoff_marker=None, recipient_input=None):
            from security_mail_capture import mail_capture
            # Actual SMTP transfer and separate recipient-side read for the
            # supervised handoff; no real recipient or external mailbox.
            with mail_capture() as (mail_port, recipient_port, messages, _):
                result = subprocess.run(
                    ['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
                     '-c', 'Release', '--no-build', '--no-restore', '--', 'provision-coordinator'],
                    cwd=root, env=dict(os.environ, PROBE_AUTHORITY=metadata['issuer'],
                                       PROBE_PROVISIONING_SECRET=secret, PROBE_INTROSPECTION_SECRET=introspection_secret,
                                       PROBE_ACCESS_TOKEN=high['access_token'], PROBE_LOW_ACTOR_TOKEN=low['access_token'],
                                       PROBE_COORDINATOR_STAGE=stage, PROBE_MAIL_PORT=str(mail_port),
                                       PROBE_RECIPIENT_PORT=str(recipient_port), **config),
                    input=recipient_input if recipient_input is not None else b'', capture_output=True, timeout=120)
                require(messages.empty(), 'Unconsumed supervised handoff message')
            stdout = result.stdout.decode('utf-8', errors='replace')
            stderr = result.stderr.decode('utf-8', errors='replace')
            if result.returncode:
                import re
                match = re.search(r'Coordinator probe (/(?:provision|wrong-org|unavailable|new|interrupt|cancel-bound|cancel-missing|cancel-orphan|cancel-missing-unavailable|cancel-wrong-org|cancel-unknown|reserve-missing|interrupt-orphan|retry-missing|retry-orphan|stage-target|stage-unavailable|stage-wrong-org|stage-cancelled|provision-stage|cancel-staged|credential-issue|credential-unavailable|credential-wrong-org|credential-cancelled|credential-claim|credential-wrong-claim|password-write|password-wrong-ticket|password-unavailable|handoff-issue|handoff-wrong-org|handoff-cancelled|handoff-unavailable|handoff-confirm|handoff-wrong-proof|witness|witness-wrong-org|witness-cancelled|witness-unavailable|recipient-password|recipient-password-wrong-org|recipient-password-unavailable|enable-recipient|enable-wrong-org|enable-unavailable|target-identity|target-proof|target-proof-wrong-org|target-proof-cancelled|target-proof-unavailable|capture-actor|activate-local|activate-local-wrong-org|issue-ordinary|list-own|revoke-own|suspend-ordinary)) HTTP (\d{3}) expected (\d{3})', stderr)
                detail = '; ' + match[1] + ' HTTP ' + match[2] + ' expected ' + match[3] if match else ''
                raise RuntimeError('Coordinator probe failed at ' + stage + detail)
            require(marker in stdout, 'Missing coordinator evidence')
            print(marker, flush=True)
            if additional_marker is not None:
                require(additional_marker in stdout, 'Missing additional coordinator evidence')
                print(additional_marker, flush=True)
            if handoff_marker is not None:
                require(handoff_marker in stdout, 'Missing handoff evidence')
                print(handoff_marker, flush=True)

        def reservation_username(request_id):
            return 'enroll-' + config['PROBE_EXPECTED_ORGANIZATION'].replace('-', '') + '-' + request_id.replace('-', '')

        def provider_account(reservation, request_id=None, credential_id=None, temporary=True, enabled=False, read_token=None):
            username = reservation_username(request_id or config['PROBE_RESERVATION_REQUEST'])
            matches = admin_json('/users?' + urllib.parse.urlencode({'username': username, 'exact': 'true', 'max': 2}), read_token)
            require(len(matches) == 1, 'Expected exactly one reserved provider account')
            user = admin_json('/users/' + matches[0]['id'], read_token)
            require(user['username'] == username and user.get('enabled') is enabled
                    and user.get('attributes', {}).get('platformEnrollmentOwner') == [reservation['nonce'].replace('-', '')]
                    and user.get('attributes', {}).get('platformEnrollmentOrganization') == [config['PROBE_EXPECTED_ORGANIZATION'].replace('-', '')],
                    'Reserved provider readback did not match committed ownership')
            credentials = admin_json('/users/' + user['id'] + '/credentials', read_token)
            if credential_id is None:
                require(not credentials, 'Unexpected provider credential')
            else:
                require(len(credentials) == 1 and credentials[0].get('id') == credential_id
                        and credentials[0].get('type') == 'password'
                        and ('UPDATE_PASSWORD' in user.get('requiredActions', [])) == temporary,
                        'Exact temporary password metadata not observed')
            return user['id']

        probe('interrupt', 'PASS: verified reservation committed before disabled provider creation; interrupted before binding')
        before = state()
        require(before['subject'] is None and before['bound_at'] is None, 'Binding committed before simulated interruption')
        provider_subject = provider_account(before)
        restart()
        require(state() == before, 'Reservation changed after database restart')
        print('PASS: committed reservation survived actual database restart with original nonce and deadline', flush=True)
        probe('resume', 'PASS: resumed verified provisioning and exact binding retry')
        after = state(bound=True)
        require(all(after[k] == before[k] for k in ('nonce', 'reserved_at', 'expires_at'))
                and after['subject'] == provider_subject and after['bound_at'] is not None
                and provider_account(after) == provider_subject, 'Binding did not preserve original reservation or provider subject')
        require(len(reserved_users()) == 4, 'Coordinator created duplicate accounts before cancellation')
        print('PASS: exact disabled provider subject and atomic approval recovered after interruption, no extra accounts or sessions', flush=True)
        probe('cancel', 'PASS: verified cancellation before and after disabled creation and binding; unavailable inspection cannot revive intent')
        cancelled = cancellation_state()
        rows = {r['request']: r for r in cancelled}
        missing_request = config['PROBE_CANCEL_MISSING_REQUEST']
        orphan_request = config['PROBE_CANCEL_ORPHAN_REQUEST']
        require(rows[missing_request]['subject'] is None and rows[orphan_request]['subject'] is None
                and rows[config['PROBE_RESERVATION_REQUEST']]['subject'] == provider_subject,
                'Cancelled reservation evidence changed subject')
        missing = admin_json('/users?' + urllib.parse.urlencode({
            'username': reservation_username(missing_request), 'exact': 'true', 'max': 2}))
        require(not missing, 'Cancellation unexpectedly created missing provider account')
        orphan_subject = provider_account(rows[orphan_request], orphan_request)
        require(orphan_subject != provider_subject and provider_account(after) == provider_subject
                and len(reserved_users()) == 5, 'Cancellation changed provider accounts')
        probe('cancel-retry', 'PASS: read-only cancellation retry observes missing and retained disabled accounts without recreation')
        require(cancellation_state() == cancelled and provider_account(rows[orphan_request], orphan_request) == orphan_subject
                and len(reserved_users()) == 5, 'Cancellation retry changed audit or provider identity')
        probe('stage', 'PASS: verified actor stages exact disabled provider account without target login or credential delivery')
        staged = staging_state()
        require(staged['subject'] == provider_account(staged, config['PROBE_STAGE_REQUEST'])
                and len(reserved_users()) == 6 and cancellation_state(staged=True) == cancelled,
                'Provider staging changed cancellation or disabled provider evidence')
        probe('stage-retry', 'PASS: exact verified staging retry cannot recreate or cancel staged account')
        require(staging_state() == staged and len(reserved_users()) == 6,
                'Staging retry changed durable account or audit evidence')
        probe('credential', 'PASS: verified single-use credential setup authorization issued and claimed without password, delivery or target activation',
              'PASS: actual initial temporary password written once and observed on exact disabled account; no delivery or activation',
              'PASS: actual SMTP supervised handoff challenge received and confirmed once under exact credential and current MFA; no human identity claim')
        authorization = credential_state()
        initial_write = initial_write_state()
        handoff = handoff_state()
        require(staging_state() == staged
                and provider_account(staged, config['PROBE_STAGE_REQUEST'], initial_write['credential_id']) == staged['subject']
                and provider_account(after) == provider_subject and provider_account(rows[orphan_request], orphan_request) == orphan_subject
                and len(reserved_users()) == 6, 'Initial write changed unrelated provider account or local state')
        restart()
        require(credential_state() == authorization and initial_write_state() == initial_write and handoff_state() == handoff,
                'Credential authorization or write audit lost or changed after restart')
        probe('credential-retry', 'PASS: committed authorization cannot be reissued after process and database restart')
        require(credential_state() == authorization and staging_state() == staged and initial_write_state() == initial_write
                and handoff_state() == handoff
                and provider_account(staged, config['PROBE_STAGE_REQUEST'], initial_write['credential_id']) == staged['subject'],
                'Credential replay or reissue changed durable evidence or provider credential')
        _, _, witness_low = browser_login(metadata, base, witness_user, witness_password)
        witness_logout, _, witness_high = browser_login(metadata, base, witness_user, witness_password, otp_secret=witness_otp)
        require(token_claims(witness_high['access_token']).get('sub') == witness_subject,
                'Independent witness token subject mismatch')
        seed_witness(witness_high['access_token'], witness_low['access_token'])
        probe('witness', 'PASS: distinct scoped MFA witness attests exact handoff once; original actor cannot self-attest')
        witnessed = witness_state()
        require(staging_state() == staged and handoff_state() == handoff and initial_write_state() == initial_write
                and cancellation_state(staged=True, witnessed=True) == cancelled
                and provider_account(staged, config['PROBE_STAGE_REQUEST'], initial_write['credential_id']) == staged['subject'],
                'Independent attestation changed account or credential state')
        restart()
        probe('witness-retry', 'PASS: independent attestation cannot be replayed after database restart')
        require(witness_state() == witnessed, 'Independent attestation audit changed after restart')
        recipient_secret = secrets.token_bytes(32)
        probe('recipient-password', 'PASS: actual recipient-simulated password replaces discarded temporary credential once while account remains disabled',
              recipient_input=recipient_secret)
        recipient_setup = recipient_password_state()
        require(provider_account(staged, config['PROBE_STAGE_REQUEST'], recipient_setup['credential_id'], temporary=False) == staged['subject']
                and staging_state() == staged and witness_state() == witnessed and initial_write_state() == initial_write,
                'Recipient replacement changed identity or prior audit')
        restart()
        probe('recipient-password-retry', 'PASS: recipient password replacement denied after process and database restart')
        require(recipient_password_state() == recipient_setup, 'Recipient password audit changed after restart')
        probe('enable-no-grant', 'PASS: missing activation grant prevents provider enablement')
        grant_enablement()
        # Fixture-only synthetic profile completion, not a production profile
        # or recipient identity verification process. Preserve ownership attributes.
        # The reserved username has 72 characters; using it as an email local
        # part exceeds the 64-octet limit. Use a short synthetic address.
        # Earlier real SMTP/DB restart checks can outlive bootstrap access.
        # Refresh only the disposable setup credential, not an application token.
        admin = bootstrap_token()
        target_profile = admin_json('/users/' + staged['subject'])
        put('/users/' + staged['subject'], {
            'username': target_profile['username'], 'enabled': False,
            'attributes': target_profile['attributes'], 'requiredActions': target_profile.get('requiredActions', []),
            'firstName': 'Disposable', 'lastName': 'Recipient',
            'email': 'recipient-' + staged['subject'].replace('-', '') + '@example.invalid'})
        require(provider_account(staged, config['PROBE_STAGE_REQUEST'], recipient_setup['credential_id'], temporary=False) == staged['subject'],
                'Fixture profile setup changed provider ownership or credential')
        probe('enable', 'PASS: exact provider account enabled once after verified credential setup and explicit activation grant')
        enabled_evidence = enablement_state()
        require(provider_account(staged, config['PROBE_STAGE_REQUEST'], recipient_setup['credential_id'], temporary=False, enabled=True) == staged['subject']
                and staging_state() == staged, 'Provider enablement changed inactive local account')
        # Real browser authorization-code/PKCE exchange with the exact secret
        # written by the previous disposable process. No password in argv/env.
        target_logout, _, target_tokens = browser_login(metadata, base,
            reservation_username(config['PROBE_STAGE_REQUEST']), recipient_secret.hex().upper())
        del recipient_secret
        require(token_claims(target_tokens['access_token']).get('sub') == staged['subject'],
                'Target login returned a different identity')
        config['PROBE_TARGET_TOKEN'] = target_tokens['access_token']
        config['PROBE_TARGET_SUBJECT'] = staged['subject']
        probe('target-login', 'PASS: actual target authorization-code token verified by production bearer middleware',
              'PASS: exact live target login evidence committed once without local activation')
        target_login = target_login_state()
        target_claims = token_claims(target_tokens['access_token'])
        require(target_login['sid'] == target_claims['sid'] and target_login['authenticated_at'] == target_claims['auth_time']
                and target_login['credential_id'] == recipient_setup['credential_id']
                and staging_state() == staged, 'Committed target proof does not match exact live token or changed local account')
        restart()
        probe('target-proof-retry', 'PASS: target login evidence cannot be replayed after database restart')
        require(target_login_state() == target_login and staging_state() == staged,
                'Target login evidence changed after restart')
        result = subprocess.run(
            ['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
             '-c', 'Release', '--no-build', '--no-restore'],
            cwd=root, env=dict(os.environ, **config, PROBE_AUTHORITY=metadata['issuer'],
                PROBE_ACCESS_TOKEN=target_tokens['access_token'], PROBE_ID_TOKEN=target_tokens['id_token'],
                PROBE_EXPECTED_SUBJECT=staged['subject'], PROBE_SESSION_STAGE='suspended',
                PROBE_INTROSPECTION_SECRET=introspection_secret, PROBE_INTROSPECTION_EXPECTED='local-denied'),
            capture_output=True, text=True, timeout=90)
        if result.returncode:
            # Only numeric status evidence and fixed exception categories;
            # never forward arbitrary subprocess output, tokens or secrets.
            import re
            match = re.search(r'Unexpected probe status: (\d{3}); expected (\d{3})\.', result.stderr)
            detail = ('; HTTP ' + match[1] + ' expected ' + match[2]) if match else ''
            if 'NpgsqlException' in result.stderr or 'SocketException' in result.stderr:
                detail += '; database/transport exception'
            raise RuntimeError('Inactive local target probe failed (exit ' + str(result.returncode) + ')' + detail)
        require('PASS: provider-aware session gate (local-denied)' in result.stdout,
                'Missing inactive local target denial evidence')
        print('PASS: real recipient password and verified provider token still cannot authorize internal account/session/business access', flush=True)
        probe('enable-retry', 'PASS: external enablement cannot be repeated after process and database restart')
        # Recheck all inactive-state and cancellation evidence before activation.
        require(cancellation_state(staged=True, witnessed=True) == cancelled and staging_state() == staged,
                'Pre-activation evidence changed')
        grant_account_management()
        config['PROBE_TARGET_ACCOUNT'] = staged['account']
        probe('local-operations', 'PASS: live atomic local activation, original-auth session issuance, self revocation and scoped MFA suspension')
        operations = operations_state()
        require(operations['account'] == staged['account'] and operations['active'] is False
                and operations['membership_active'] is True and operations['identity_active'] is True
                and operations['activated_at'] is not None and operations['activated_by'] == witnessed['verifier']
                and operations['audit_count'] == 2 and len(operations['sessions']) == 1
                and operations['sessions'][0]['revoked'] is True
                and operations['sessions'][0]['auth'] == target_claims['auth_time']
                and operations['sessions'][0]['deadline'] == target_claims['auth_time'] + 43200,
                'Activation, suspension or original-authentication session audit mismatch')
        restart()
        require(operations_state() == operations, 'Local operation evidence changed after restart')
        status, _, _ = target_logout(metadata['end_session_endpoint'], {
            'client_id': 'business-native', 'refresh_token': target_tokens['refresh_token']})
        require(status == 204, 'Target provider logout failed')
        probe('target-proof-logged-out', 'PASS: logged-out target token denied by live provider check')
        require(target_login_state() == target_login, 'Target logout changed original evidence')
        del config['PROBE_TARGET_TOKEN']
        del config['PROBE_TARGET_SUBJECT']
        pending_suspension = suspension_state()
        require(pending_suspension['observed_at'] is None, 'Suspension acknowledged before provider readback')
        probe('suspension-unavailable', 'PASS: unavailable provider leaves committed local suspension pending')
        require(suspension_state() == pending_suspension and operations_state() == operations,
                'Provider outage changed committed local denial or queue')
        restart()
        require(enablement_state() == enabled_evidence and operations_state() == operations
                and suspension_state() == pending_suspension, 'Pending suspension or previous evidence changed after restart')
        probe('queued-suspension-unavailable', 'PASS: queued suspension outage leaves exact claim pending without immediate retry')
        leased = suspension_state()
        require(leased['observed_at'] is None and leased['attempts'] == 1 and leased['leased']
                and operations_state() == operations, 'Outage changed local denial or lost lease')
        restart()
        require(suspension_state() == leased, 'Suspension lease lost after restart')
        suspension_state(expire_lease=True)
        def run_suspension(expected):
            result = subprocess.run(['dotnet', 'run', '--project', str(root / 'apps/backend/Platform.Api'),
                '-c', 'Release', '--no-build', '--no-restore', '--no-launch-profile', '--', '--identity-maintenance-once'],
                cwd=root, env=dict(os.environ, DOTNET_ENVIRONMENT='Development', ASPNETCORE_ENVIRONMENT='Development',
                    SHIFT_IDENTITY_MAINTENANCE_ENABLED='1', SHIFT_IDENTITY_MAINTENANCE_KIND='queued-suspension',
                    SHIFT_IDENTITY_MAINTENANCE_CONNECTION=config['PROBE_QUEUED_SUSPENSION_CONNECTION'],
                    SHIFT_IDENTITY_MAINTENANCE_AUTHORITY=metadata['issuer'],
                    SHIFT_IDENTITY_MAINTENANCE_PROVIDER_SECRET=secret), capture_output=True, text=True, timeout=90)
            require(result.returncode == 0 and result.stdout.strip() == expected, 'Queued suspension maintenance outcome mismatch')
        run_suspension('maintenance completed=1 pending=0 limit=0')
        run_suspension('maintenance completed=0 pending=0 limit=0')
        probe('suspension-reconcile', 'PASS: exact suspended provider account disabled and observed once; unrelated request and replay denied')
        reconciled = suspension_state()
        require(reconciled['attempts'] == 2 and not reconciled['leased'], 'Suspension retry evidence mismatch')
        print('PASS: actual queued suspension maintenance resumed after outage, durable lease and restart without caller-selected request', flush=True)
        require(reconciled['observed_at'] is not None
                and all(reconciled[k] == pending_suspension[k] for k in ('request','audit','queued_at'))
                and operations_state() == operations, 'Suspension observation or local state mismatch')
        restart()
        require(suspension_state() == reconciled and operations_state() == operations,
                'Suspension acknowledgement changed after restart')
        status, _, _ = witness_logout(metadata['end_session_endpoint'], {
            'client_id': 'business-native', 'refresh_token': witness_high['refresh_token']})
        require(status == 204, 'Independent witness provider logout failed')
        probe('witness-logged-out', 'PASS: actual witness provider logout denies attestation')
        status, _, _ = logout(metadata['end_session_endpoint'], {
            'client_id': 'business-native', 'refresh_token': high['refresh_token']})
        require(status == 204, 'Coordinator actor provider logout failed')
        probe('logged-out', 'PASS: actual provider logout denies reservation retry and new request')
        # Final independent HTTP readback uses the existing realm-scoped
        # fixture service identity, not a long-lived bootstrap administrator.
        # All customer and witness logout assertions remain unchanged.
        final_read_token = scoped_fixture_token()
        require(cancellation_state(staged=True, witnessed=True) == cancelled and operations_state() == operations and len(reserved_users(final_read_token)) == 6
                and witness_state() == witnessed and recipient_password_state() == recipient_setup and enablement_state() == enabled_evidence
                and target_login_state() == target_login and suspension_state() == reconciled
                and credential_state() == authorization and initial_write_state() == initial_write and handoff_state() == handoff
                and provider_account(staged, config['PROBE_STAGE_REQUEST'], recipient_setup['credential_id'], temporary=False, enabled=False, read_token=final_read_token) == staged['subject'],
                'Coordinator retry or denied request changed committed cancellation/staging evidence')
        print('PASS: committed cancellation audit preserved, exact disabled orphan retained, missing account not created, no extra internal accounts or sessions', flush=True)
        print('PASS: exact disabled provider subject linked to one inactive internal account, immutable staging audit before local activation', flush=True)
        print('PASS: single committed digest-only authorization and claim audit survive restart and logout', flush=True)
        print('PASS: initial temporary password observation audit survives subsequent replacement, restart and denied retries; target remains locally inactive', flush=True)
        print('PASS: simulated handoff confirmation audit survives actual database restart and actor logout', flush=True)
        print('PASS: independent witness attestation audit survives database restart and both actor logouts; target remains locally inactive', flush=True)
        print('PASS: one recipient-simulated replacement credential and immutable audit survive restart and logout', flush=True)
        print('PASS: exact provider enablement audit survives restart and logout; real target login verified, internal business access remains denied', flush=True)
        print('PASS: exact live target login receipt survives restart and logout; suspended target and revoked local session remain denied', flush=True)
        print('PASS: actual provider disablement follows durable local suspension, outage recovery and restart; independent final disabled readback', flush=True)

        # Separate maintenance acceptance after the original enrollment flow.
        # The worker selects only committed abandoned requests; no user input
        # and no provider mutation by the worker.
        def observe_abandoned(expected):
            result = subprocess.run(['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
                '-c', 'Release', '--no-build', '--no-restore', '--', 'abandoned-reservation'],
                cwd=root, env=dict(os.environ, **config, PROBE_AUTHORITY=metadata['issuer'],
                    PROBE_PROVISIONING_SECRET=secret), capture_output=True, text=True, timeout=90)
            require(result.returncode == 0 and result.stdout.strip() == expected,
                    'Abandoned reservation worker expected ' + expected)
        require(abandoned_state() == [], 'Unexpected initial observation state')
        for _ in range(3):
            observe_abandoned('Observed')
        observe_abandoned('Empty')
        observations = {r['request']: r for r in abandoned_state()}
        require(set(observations) == {missing_request, orphan_request, config['PROBE_RESERVATION_REQUEST']}
                and all(r['attempts'] == 1 and not r['leased'] and r['observed_at'] for r in observations.values())
                and observations[missing_request]['result'] == 'missing' and observations[missing_request]['subject'] is None
                and observations[orphan_request]['result'] == 'disabled' and observations[orphan_request]['subject'] == orphan_subject
                and observations[config['PROBE_RESERVATION_REQUEST']]['result'] == 'disabled'
                and observations[config['PROBE_RESERVATION_REQUEST']]['subject'] == provider_subject,
                'Actual abandonment observation scope or evidence mismatch')
        restart()
        require({r['request']: r for r in abandoned_state()} == observations, 'Abandoned observation lost after restart')
        print('PASS: actual missing and exact disabled abandoned provider reservations observed once and preserved after database restart', flush=True)

        # Simulate the delayed arrival of an earlier provider create using the
        # disposable setup service. The observer cannot perform this write.
        # The local reservation remains permanently cancelled.
        final_read_token = scoped_fixture_token()
        status, _ = request('POST', realm + '/users', final_read_token, {
            'username': reservation_username(missing_request), 'enabled': False,
            'attributes': {'platformEnrollmentOwner': [rows[missing_request]['nonce'].replace('-', '')],
                           'platformEnrollmentOrganization': [config['PROBE_EXPECTED_ORGANIZATION'].replace('-', '')]}})
        require(status == 201, 'Disposable delayed create simulation failed')
        late_subject = provider_account(rows[missing_request], missing_request, read_token=final_read_token)
        abandoned_state(recheck_missing=True)
        # Exercise the actual separate maintenance entry point, not just
        # the test probe. One bounded cycle drains the scheduled claim.
        maintenance_env = dict(os.environ, DOTNET_ENVIRONMENT='Development', ASPNETCORE_ENVIRONMENT='Development',
            SHIFT_IDENTITY_MAINTENANCE_ENABLED='1', SHIFT_IDENTITY_MAINTENANCE_KIND='abandoned-reservation',
            SHIFT_IDENTITY_MAINTENANCE_CONNECTION=config['PROBE_ABANDONED_CONNECTION'],
            SHIFT_IDENTITY_MAINTENANCE_AUTHORITY=metadata['issuer'],
            SHIFT_IDENTITY_MAINTENANCE_PROVIDER_SECRET=secret)
        def maintenance_once(env, expected_code, expected_message):
            result = subprocess.run(['dotnet', 'run', '--project', str(root / 'apps/backend/Platform.Api'),
                '-c', 'Release', '--no-build', '--no-restore', '--no-launch-profile', '--', '--identity-maintenance-once'],
                cwd=root, env=env, capture_output=True, text=True, timeout=90)
            actual = result.stdout.strip() if expected_code == 0 else result.stderr.strip()
            require(result.returncode == expected_code and actual == expected_message,
                    'Separate identity maintenance process outcome mismatch')
        maintenance_once(dict(maintenance_env, SHIFT_IDENTITY_MAINTENANCE_ENABLED='0'), 2,
                         'Identity maintenance is disabled.')
        maintenance_once(dict(maintenance_env, DOTNET_ENVIRONMENT='Production'), 2,
                         'Identity maintenance is disabled.')
        maintenance_once(maintenance_env, 0, 'maintenance completed=1 pending=0 limit=0')
        maintenance_once(maintenance_env, 0, 'maintenance completed=0 pending=0 limit=0')
        observe_abandoned('Empty')
        print('PASS: actual separate development maintenance command drains scheduled lease; disabled and production modes refused', flush=True)
        updated = {r['request']: r for r in abandoned_state()}
        require(updated[missing_request]['attempts'] == 2 and updated[missing_request]['result'] == 'disabled'
                and updated[missing_request]['subject'] == late_subject and not updated[missing_request]['leased']
                and all(updated[k] == observations[k] for k in observations if k != missing_request)
                and cancellation_state(staged=True, witnessed=True) == cancelled and operations_state() == operations
                and len(reserved_users(final_read_token)) == 7,
                'Delayed provider creation observation adopted or changed local identity')
        print('PASS: actual delayed disabled provider creation observed without adoption, binding, activation or local session', flush=True)

        # Separate real provider target with synthetic previous enablement
        # evidence, deliberately never activated in the control database.
        expired = prepare_expired()
        expired_username = 'enroll-' + expired['org'].replace('-', '') + '-' + expired['request'].replace('-', '')
        admin = bootstrap_token()
        expired_attributes = {'platformEnrollmentOwner': [expired['nonce'].replace('-', '')],
                              'platformEnrollmentOrganization': [expired['org'].replace('-', '')]}
        require(request('POST', realm + '/users', admin, {'username': expired_username, 'enabled': False,
                'firstName': 'Expired', 'lastName': 'Fixture',
                'email': 'expired-' + expired['request'].replace('-', '') + '@example.invalid',
                'attributes': expired_attributes})[0] == 201, 'Disposable expired target creation failed')
        matches = admin_json('/users?' + urllib.parse.urlencode({'username': expired_username, 'exact': 'true', 'max': 2}))
        require(len(matches) == 1, 'Expected one disposable expired target')
        expired_subject = matches[0]['id']
        require(request('PUT', realm + '/users/' + expired_subject + '/reset-password', admin,
                        {'type': 'password', 'value': secrets.token_hex(32), 'temporary': False})[0] == 204,
                'Disposable expired target password initialization failed')
        creds = admin_json('/users/' + expired_subject + '/credentials')
        require(len(creds) == 1 and creds[0]['type'] == 'password', 'Expected exact expired target password metadata')
        expired_credential = creds[0]['id']
        seed_expired(expired_subject, expired_credential, expired['nonce'])
        def set_expired_enabled():
            # Only the disposable setup service simulates an earlier delayed
            # enablement write. The maintenance service never enables users.
            token = bootstrap_token()
            require(request('PUT', realm + '/users/' + expired_subject, token,
                            {'enabled': True})[0] == 204, 'Simulated provider enablement failed')
        def check_expired_provider(enabled):
            token = scoped_fixture_token()
            user = admin_json('/users/' + expired_subject, token)
            credentials = admin_json('/users/' + expired_subject + '/credentials', token)
            require(user['id'] == expired_subject and user['username'] == expired_username
                    and user.get('enabled') is enabled and all(user.get('attributes', {}).get(k) == v for k, v in expired_attributes.items())
                    and len(credentials) == 1 and credentials[0]['id'] == expired_credential
                    and credentials[0]['type'] == 'password' and 'UPDATE_PASSWORD' not in user.get('requiredActions', []),
                    'Expired target provider ownership, credential or enabled state mismatch')
        set_expired_enabled()
        check_expired_provider(True)
        expired_env = dict(maintenance_env, SHIFT_IDENTITY_MAINTENANCE_KIND='expired-enablement',
                           SHIFT_IDENTITY_MAINTENANCE_CONNECTION=config['PROBE_EXPIRED_ENABLEMENT_CONNECTION'])
        require(expired_state() == {'eligible': False, 'observations': [], 'inactive': True},
                'Unexpired target unexpectedly eligible')
        maintenance_once(expired_env, 0, 'maintenance completed=0 pending=0 limit=0')
        check_expired_provider(True)
        require(expired_state('expire') == {'eligible': True, 'observations': [], 'inactive': True},
                'Expired target not selected or local state changed')
        # Wrong provider secret causes an actual authorization failure after
        # the durable claim. The worker must leave the lease pending.
        bad_env = dict(expired_env, SHIFT_IDENTITY_MAINTENANCE_PROVIDER_SECRET=secrets.token_hex(32))
        result = subprocess.run(['dotnet', 'run', '--project', str(root / 'apps/backend/Platform.Api'),
            '-c', 'Release', '--no-build', '--no-restore', '--no-launch-profile', '--', '--identity-maintenance-once'],
            cwd=root, env=bad_env, capture_output=True, text=True, timeout=90)
        require(result.returncode == 1 and result.stdout.strip() == 'maintenance completed=0 pending=1 limit=0',
                'Expired enablement provider denial not left pending')
        pending = expired_state()
        require(pending['inactive'] and len(pending['observations']) == 1
                and pending['observations'][0]['attempts'] == 1 and pending['observations'][0]['leased']
                and pending['observations'][0]['observed_at'] is None, 'Expired enablement pending lease mismatch')
        restart()
        require(expired_state() == pending, 'Expired enablement pending lease lost after restart')
        expired_env['SHIFT_IDENTITY_MAINTENANCE_CONNECTION'] = config['PROBE_EXPIRED_ENABLEMENT_CONNECTION']
        maintenance_once(expired_env, 0, 'maintenance completed=0 pending=0 limit=0')
        check_expired_provider(True)
        expired_state('expire-lease')
        # Restart may reassign the published database port.
        expired_env['SHIFT_IDENTITY_MAINTENANCE_CONNECTION'] = config['PROBE_EXPIRED_ENABLEMENT_CONNECTION']
        maintenance_once(expired_env, 0, 'maintenance completed=1 pending=0 limit=0')
        check_expired_provider(False)
        observed = expired_state()
        require(observed['inactive'] and observed['observations'][0]['attempts'] == 2
                and observed['observations'][0]['observed_at'] and not observed['observations'][0]['leased'],
                'Expired enablement disabled readback not committed')
        # An earlier delayed write can still re-enable the external account.
        # A scheduled recheck must converge on disabled again, never adopt it.
        set_expired_enabled()
        check_expired_provider(True)
        expired_state('recheck')
        maintenance_once(expired_env, 0, 'maintenance completed=1 pending=0 limit=0')
        maintenance_once(expired_env, 0, 'maintenance completed=0 pending=0 limit=0')
        check_expired_provider(False)
        final_expired = expired_state()
        require(final_expired['inactive'] and final_expired['eligible'] and len(final_expired['observations']) == 1
                and final_expired['observations'][0]['attempts'] == 3 and not final_expired['observations'][0]['leased']
                and final_expired['observations'][0]['observed_at'] >= observed['observations'][0]['observed_at']
                and operations_state() == operations,
                'Expired target recheck, prior organization isolation or local denial mismatch')
        print('PASS: actual expired enablement compensation survives provider denial and restart; delayed enablement rechecked and disabled without local activation', flush=True)
