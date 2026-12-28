"""Actual provider user-event read, atomic local denial and security email."""
import json
import os
import re
import secrets
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

from live_identity_login import browser_login, require, NoRedirect
from live_session_fixture import control_fixture
from recovery_dispatch_fixture import redeem_action
from security_mail_capture import mail_capture


def verify_provider_security_event(base, root, metadata, bootstrap_password,
                                   user, password, subject, other_user, other_password, mailbox):
    require(base.startswith('http://127.0.0.1:') and metadata['issuer'] == base + '/realms/business',
            'Security event fixture requires exact disposable business realm')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    realm = '/admin/realms/business'
    def request(method, path, token=None, fields=None, form=False):
        headers = {'Authorization': 'Bearer ' + token} if token else {}
        body = None
        if fields is not None:
            body = urllib.parse.urlencode(fields).encode('ascii') if form else json.dumps(fields).encode('utf-8')
            headers['Content-Type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
        try:
            response = opener.open(urllib.request.Request(base + path, method=method, headers=headers, data=body), timeout=20)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            payload = response.read(1048577)
            require(len(payload) <= 1048576, 'Security event fixture response too large')
            return response.status, payload
    def bootstrap():
        status, payload = request('POST', '/realms/master/protocol/openid-connect/token', fields={
            'grant_type': 'password', 'client_id': 'admin-cli', 'username': 'local-bootstrap',
            'password': bootstrap_password}, form=True)
        require(status == 200, 'Security event fixture authentication failed')
        return json.loads(payload)['access_token']
    admin = bootstrap()
    def read(path, token):
        status, payload = request('GET', realm + path, token)
        require(status == 200, 'Security event fixture read failed (HTTP ' + str(status) + ')')
        return json.loads(payload)
    profile = read('/users/' + subject, admin)
    email = profile.get('email')
    require(profile.get('id') == subject and profile.get('emailVerified') is True
            and isinstance(email, str) and email.endswith('@example.invalid'), 'Unexpected security event fixture profile')
    realm_config = read('', admin)
    realm_id = realm_config.get('id')
    require(isinstance(realm_id, str) and realm_id, 'Missing disposable provider realm ID')
    old_smtp = realm_config.get('smtpServer') or {}
    realm_config['smtpServer'] = {'host': 'recovery-mail', 'port': '2525', 'from': 'security@example.invalid',
                                  'auth': 'false', 'ssl': 'false', 'starttls': 'false'}
    require(request('PUT', realm, admin, realm_config)[0] == 204, 'Disposable SMTP configuration failed')
    old_events = read('/events/config', admin)
    enabled = dict(old_events, eventsEnabled=True, enabledEventTypes=['UPDATE_PASSWORD', 'UPDATE_EMAIL'])
    require(request('PUT', realm + '/events/config', admin, enabled)[0] == 204,
            'Disposable user events configuration failed')
    try:
        secret = secrets.token_hex(32)
        client_id = 'platform-security-event-reader'
        require(request('POST', realm + '/clients', admin, {
            'clientId': client_id, 'protocol': 'openid-connect', 'enabled': True, 'publicClient': False,
            'clientAuthenticatorType': 'client-secret', 'secret': secret, 'standardFlowEnabled': False,
            'implicitFlowEnabled': False, 'directAccessGrantsEnabled': False, 'serviceAccountsEnabled': True,
            'fullScopeAllowed': True, 'redirectUris': [], 'webOrigins': []})[0] == 201,
            'Disposable event reader client creation failed')
        def client_uuid(name):
            matches = read('/clients?' + urllib.parse.urlencode({'clientId': name}), admin)
            require(len(matches) == 1 and matches[0]['clientId'] == name, 'Unexpected event reader client')
            return matches[0]['id']
        client, manager = client_uuid(client_id), client_uuid('realm-management')
        service = read('/clients/' + client + '/service-account-user', admin)['id']
        role = read('/clients/' + manager + '/roles/view-events', admin)
        require(request('POST', realm + '/users/' + service + '/role-mappings/clients/' + manager, admin, [role])[0] == 204,
                'Disposable event reader view role failed')
        scopes = [s for s in read('/client-scopes', admin) if s.get('name') == 'kc-admin-api']
        require(len(scopes) == 1 and request('PUT', realm + '/clients/' + client + '/optional-client-scopes/' + scopes[0]['id'], admin)[0] == 204,
                'Disposable event reader audience scope failed')
        def reader_token():
            status, payload = request('POST', '/realms/business/protocol/openid-connect/token',
                fields={'grant_type': 'client_credentials', 'client_id': client_id, 'client_secret': secret,
                        'scope': 'kc-admin-api'}, form=True)
            require(status == 200, 'Disposable event reader authentication failed')
            return json.loads(payload)['access_token']
        require(request('GET', realm + '/users/' + subject, reader_token())[0] == 403,
                'Event reader unexpectedly has user-profile privileges')
        # The fixture has not yet produced any password/email change after
        # enabling event storage. Do not clear provider history to force a pass.
        query = '/events?type=UPDATE_PASSWORD&type=UPDATE_EMAIL&first=0&max=101'
        require(read(query, reader_token()) == [], 'Unexpected pre-existing security event history')
        _, _, tokens = browser_login(metadata, base, user, password)
        _, _, peer = browser_login(metadata, base, user, password)
        _, _, other = browser_login(metadata, base, other_user, other_password)
        with control_fixture(root, metadata['issuer'], subject, tokens['access_token'],
                security_event=(email, peer['access_token'], other['access_token'])) as (config, state, receipt, restart):
            def ingest(expected, supplied_secret=secret, administrative=False):
                result = subprocess.run(['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
                    '-c', 'Release', '--no-build', '--no-restore', '--',
                    'provider-administrative-event' if administrative else 'provider-security-event'],
                    cwd=root, env=dict(os.environ, **config, PROBE_AUTHORITY=metadata['issuer'],
                        PROBE_SECURITY_EVENT_REALM=realm_id, PROBE_SECURITY_EVENT_SECRET=supplied_secret),
                    capture_output=True, text=True, timeout=90)
                actual = result.stdout.strip()
                # Only bounded fixed outcome/count diagnostics; never raw subprocess output.
                allowed = bool(re.fullmatch(r'(Observed|Pending|Overflow)\|[0-9]{1,3}\|[0-9]{1,3}', actual))
                stage = re.search(r'SECURITY_EVENT_STAGE:([a-zA-Z0-9-]{1,80})', result.stderr)
                require(result.returncode == 0 and actual == expected,
                        'Event ingest expected ' + expected + '; actual ' + (actual if allowed else 'unexpected')
                        + ('; stage ' + stage[1] if stage else '') + '; exit ' + str(result.returncode))
            require(state() == '0|0|0|0|0|1', 'Unexpected initial security event state')
            ingest('Observed|0|0')
            ingest('Pending|0|0', secrets.token_hex(32))
            require(state() == '0|0|0|0|0|1', 'Provider refusal created event evidence')
            # Actual provider-owned password update action, issued only by
            # disposable setup. The event reader cannot issue this action.
            admin = bootstrap()
            path = '/users/' + subject + '/execute-actions-email?client_id=business-native&lifespan=900'
            require(request('PUT', realm + path, admin, ['UPDATE_PASSWORD'])[0] == 204,
                    'Disposable password action dispatch failed')
            with opener.open(mailbox + '/provider-recovery', timeout=10) as response:
                mail = json.loads(response.read(65536))
            require(mail.get('recipient') == email and 'login-actions/action-token' in mail.get('body', ''),
                    'Unexpected disposable password action mail')
            replacement = secrets.token_hex(32)
            redeem_action(base, mail['body'], replacement)
            time.sleep(1.2)
            try:
                browser_login(metadata, base, user, password)
            except RuntimeError as error:
                require('invalid_credentials' in str(error), 'Old password failure was not invalid credentials')
            else:
                raise RuntimeError('Old password accepted after actual event')
            browser_login(metadata, base, user, replacement)
            events = read(query, reader_token())
            require(len(events) == 1 and events[0].get('type') == 'UPDATE_PASSWORD' and events[0].get('userId') == subject
                    and events[0].get('realmId') == realm_id and isinstance(events[0].get('id'), str)
                    and type(events[0].get('time')) is int and not events[0].get('error'),
                    'Actual provider event shape or stable ID not supported')
            # Independently verify the disposable PostgreSQL state before
            # the worker opens its dedicated TCP connection. This is a
            # read-only precondition, never an alternate receipt write.
            require(state() == '0|0|0|0|0|1', 'Control database not intact before actual event receipt')
            ingest('Observed|1|0')
            require(state() == '1|1|1|0|2|1', 'Actual provider event did not atomically deny sessions and queue notice')
            recorded = receipt()
            require(len(recorded) == 1 and recorded[0]['event'] == events[0]['id'] and recorded[0]['subject'] == subject
                    and recorded[0]['kind'] == 'password_changed' and recorded[0]['occurred_ms'] == events[0]['time']
                    and recorded[0]['recipient'] == email and recorded[0]['cutoff'], 'Exact event evidence mismatch')
            print('PASS: actual provider password event committed exact receipt, two session revocations and one queued notice before restart', flush=True)
            restart()
            require(receipt() == recorded, 'Event receipt lost after database restart')
            ingest('Observed|1|0')
            require(state() == '1|1|1|0|2|1' and receipt() == recorded, 'Event replay altered cutoff or duplicated notice')
            # Exercise the actual separate opt-in development process as
            # well as the probe. An exact replay is still acknowledged,
            # but it must not cause a drain loop or repeated revocation.
            maintenance_env = dict(os.environ, DOTNET_ENVIRONMENT='Development', ASPNETCORE_ENVIRONMENT='Development',
                SHIFT_IDENTITY_MAINTENANCE_ENABLED='1', SHIFT_IDENTITY_MAINTENANCE_KIND='provider-security-event',
                SHIFT_IDENTITY_MAINTENANCE_CONNECTION=config['PROBE_SECURITY_EVENT_CONNECTION'],
                SHIFT_IDENTITY_MAINTENANCE_AUTHORITY=metadata['issuer'],
                SHIFT_IDENTITY_MAINTENANCE_REALM_ID=realm_id, SHIFT_IDENTITY_MAINTENANCE_PROVIDER_SECRET=secret)
            def maintenance_once(env, code, line, stderr=False):
                result = subprocess.run(['dotnet', 'run', '--project', str(root / 'apps/backend/Platform.Api'),
                    '-c', 'Release', '--no-build', '--no-restore', '--no-launch-profile', '--', '--identity-maintenance-once'],
                    cwd=root, env=env, capture_output=True, text=True, timeout=90)
                output = result.stderr.strip() if stderr else result.stdout.strip()
                require(result.returncode == code and output == line, 'Actual security event maintenance outcome mismatch')
            maintenance_once(dict(maintenance_env, SHIFT_IDENTITY_MAINTENANCE_ENABLED='0'),
                2, 'Identity maintenance is disabled.', stderr=True)
            maintenance_once(dict(maintenance_env, DOTNET_ENVIRONMENT='Production'),
                2, 'Identity maintenance is disabled.', stderr=True)
            maintenance_once(dict(maintenance_env, SHIFT_IDENTITY_MAINTENANCE_PROVIDER_SECRET=secrets.token_hex(32)),
                1, 'security-event observation=Pending acknowledged=0 unresolved=0')
            maintenance_once(maintenance_env, 0, 'security-event observation=Observed acknowledged=1 unresolved=0')
            require(state() == '1|1|1|0|2|1' and receipt() == recorded,
                    'Event maintenance retry altered exact receipt or cutoff')
            print('PASS: actual opt-in event maintenance one-shot reports observed or pending without duplicate audit; production refused', flush=True)
            with mail_capture() as (port, _, messages, refused):
                def notify(expected):
                    result = subprocess.run(['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
                        '-c', 'Release', '--no-build', '--no-restore', '--', 'security-notification'],
                        cwd=root, env=dict(os.environ, **config, PROBE_MAIL_PORT=str(port)),
                        capture_output=True, text=True, timeout=90)
                    require(result.returncode == 0 and result.stdout.strip() == expected,
                            'Actual event notification outcome mismatch')
                notify('Delivered')
                recipient, subject_line, body = messages.get(timeout=5)
                require(recipient == email and subject_line == 'SHIFT account security notice'
                        and 'Your account password was changed.' in body, 'Actual provider event notification mismatch')
                notify('Empty')
                require(messages.empty() and state() == '1|1|1|1|2|1', 'Actual provider event notification replay')
            print('PASS: actual Keycloak password event read with view-events, durable exact replay after restart and actual SMTP notice', flush=True)

            # Enable admin audit only for these disposable mutations. No
            # representation (which may contain private credentials) stored.
            admin = bootstrap()
            config_now = read('/events/config', admin)
            require(request('PUT', realm + '/events/config', admin,
                            dict(config_now, adminEventsEnabled=True, adminEventsDetailsEnabled=False))[0] == 204,
                    'Disposable administrative event configuration failed')
            admin_query = '/admin-events?resourceTypes=USER&operationTypes=UPDATE&operationTypes=ACTION&operationTypes=DELETE&first=0&max=101'
            require(read(admin_query, reader_token()) == [], 'Unexpected initial administrative user events')
            ingest('Observed|0|0', administrative=True)
            new_email = 'changed-' + secrets.token_hex(8) + '@example.invalid'
            require(request('PUT', realm + '/users/' + subject, admin,
                            {'email':new_email,'emailVerified':True})[0] == 204,
                    'Disposable provider contact change failed')
            require(read('/users/' + subject, admin).get('email') == new_email,
                    'Actual provider changed contact not observed')
            final_password = secrets.token_hex(32)
            require(request('PUT', realm + '/users/' + subject + '/reset-password', admin,
                            {'type':'password','value':final_password,'temporary':False})[0] == 204,
                    'Disposable administrative password reset failed')
            admin_events = read(admin_query, reader_token())
            require(len(admin_events) == 2 and all(e.get('realmId') == realm_id and e.get('resourceType') == 'USER'
                    and isinstance(e.get('id'),str) and not e.get('error') for e in admin_events),
                    'Actual administrative event shape unsupported')
            require({e.get('resourcePath') for e in admin_events} == {'users/'+subject,'users/'+subject+'/reset-password'},
                    'Unexpected administrative event target')
            ingest('Observed|2|0', administrative=True)
            require(state() == '3|3|3|1|2|1','Administrative receipt, audit, notice or isolation mismatch')
            admin_recorded = receipt()
            require({e['event'] for e in admin_recorded} == {recorded[0]['event'], *('admin-'+e['id'] for e in admin_events)}
                    and sorted(e['kind'] for e in admin_recorded) == ['password_changed','password_changed','provider_account_changed']
                    and all(e['recipient'] == email for e in admin_recorded),
                    'Administrative event identity, kind or original verified recipient mismatch')
            ingest('Observed|2|0', administrative=True)
            require(receipt() == admin_recorded, 'Administrative replay changed receipt or cutoff')
            with mail_capture() as (port, _, messages, refused):
                notify('Delivered')
                notify('Delivered')
                notify('Empty')
                mail = [messages.get(timeout=5),messages.get(timeout=5)]
                require(all(m[0]==email and m[1]=='SHIFT account security notice' for m in mail)
                        and any('administrative change' in m[2] for m in mail)
                        and any('password was changed' in m[2] for m in mail)
                        and messages.empty() and state()=='3|3|3|3|2|1',
                        'Administrative change notices not delivered to original verified contact')
            print('PASS: actual administrative provider email and password changes, independent event IDs, exact replay and original-contact notices', flush=True)
            # Known lost-history evidence comes from an explicit independent
            # disposable incident, not from a successful/empty poll.
            gap_env = dict(maintenance_env, SHIFT_IDENTITY_MAINTENANCE_KIND='provider-event-gap',
                SHIFT_IDENTITY_MAINTENANCE_CONNECTION=config['PROBE_SECURITY_GAP_CONNECTION'],
                SHIFT_IDENTITY_MAINTENANCE_EVIDENCE_ID=config['PROBE_SECURITY_GAP_EVIDENCE'],
                SHIFT_IDENTITY_MAINTENANCE_GAP_REASON='history_lost')
            maintenance_once(gap_env, 0, 'provider-gap quarantined')
            require(state()=='3|3|3|3|2|0','Issuer incident failed to revoke remaining local peer account')
            maintenance_once(gap_env, 0, 'provider-gap quarantined')
            ingest('Observed|2|0', administrative=True)
            require(state()=='3|3|3|3|2|0','Successful late observation incorrectly lifted issuer incident')
    finally:
        # Restore only disposable event configuration; never delete events.
        cleanup_token = bootstrap()
        require(request('PUT', realm + '/events/config', cleanup_token, old_events)[0] == 204,
                'Disposable user event configuration restoration failed')
        # Earlier execution must not leak the event fixture's SMTP settings
        # into the subsequent enrollment/recovery acceptance.
        current_realm = read('', cleanup_token)
        current_realm['smtpServer'] = old_smtp
        require(request('PUT', realm, cleanup_token, current_realm)[0] == 204,
                'Disposable SMTP configuration restoration failed')
