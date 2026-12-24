"""Test-only browser protocol harness; never used for application sign-in."""
import base64
import hashlib
import hmac
import time
from html.parser import HTMLParser
import http.cookiejar
import json
import os
import secrets
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from live_session_fixture import control_fixture


class LoginForm(HTMLParser):
    def __init__(self, form_id='kc-form-login'):
        super().__init__()
        self.form_id = form_id
        self.action = None
        self.in_login = False
        self.hidden = {}

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == 'form':
            self.in_login = values.get('id') == self.form_id
            if self.in_login:
                self.action = values.get('action')
        if tag == 'input' and self.in_login and values.get('type') == 'hidden' and values.get('name'):
            self.hidden[values['name']] = values.get('value', '')

    def handle_endtag(self, tag):
        if tag == 'form':
            self.in_login = False


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def browser_login(metadata, base, user, password, otp_secret=None, client_id='business-native', requested_acr=None):
    # Browsers treat HTTP loopback as a trustworthy origin. Python's default
    # CookieJar does not send Secure cookies there. This exception is strictly
    # limited to the disposable test harness, never application authentication.
    parsed = urllib.parse.urlsplit(base)
    require(parsed.scheme == 'http' and parsed.hostname == '127.0.0.1' and parsed.port,
            'Test harness requires local loopback')
    cookies = http.cookiejar.CookieJar(policy=http.cookiejar.DefaultCookiePolicy(
        secure_protocols=('https', 'wss', 'http')))
    browser = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect(),
        urllib.request.HTTPCookieProcessor(cookies))

    def request(url, fields=None):
        require(url.startswith(base + '/'), 'Unexpected identity origin')
        data = None if fields is None else urllib.parse.urlencode(fields).encode('ascii')
        try:
            response = browser.open(urllib.request.Request(url, data=data,
                headers={'Origin': base} if data is not None else {}), timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, response.read(), response.headers

    redirect = 'http://127.0.0.1:49152/callback'
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode('ascii')).digest()).decode('ascii').rstrip('=')
    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    fields = {'client_id': client_id, 'response_type': 'code', 'scope': 'openid',
              'redirect_uri': redirect, 'state': state, 'nonce': nonce,
              'code_challenge': challenge, 'code_challenge_method': 'S256'}
    if requested_acr is not None:
        fields['acr_values'] = requested_acr
    elif otp_secret is not None:
        fields['acr_values'] = 'enrollment-mfa'
    status, body, _ = request(metadata['authorization_endpoint'] + '?' + urllib.parse.urlencode(fields))
    require(status == 200, 'Login page unavailable')
    form = LoginForm()
    form.feed(body.decode('utf-8'))
    require(form.action is not None, 'Login form unavailable')
    action = urllib.parse.urljoin(base, form.action)
    status, login_body, headers = request(action, dict(form.hidden, username=user, password=password, credentialId=''))
    if otp_secret is not None:
        require(status == 200, 'MFA login did not require a second factor')
        otp_form = LoginForm('kc-otp-login-form')
        otp_form.feed(login_body.decode('utf-8'))
        require(otp_form.action is not None, 'OTP form unavailable')
        # RFC 6238, using only the randomly generated disposable fixture seed.
        counter = int(time.time()) // 30
        digest = hmac.new(otp_secret.encode('ascii'), counter.to_bytes(8, 'big'), hashlib.sha1).digest()
        offset = digest[-1] & 15
        value = (int.from_bytes(digest[offset:offset+4], 'big') & 0x7fffffff) % 1000000
        status, login_body, headers = request(urllib.parse.urljoin(base, otp_form.action),
                                              dict(otp_form.hidden, otp=f'{value:06d}'))
    if status not in (302, 303):
        # Only allowlisted markers and cookie names; never log HTML, URLs, credentials or tokens.
        markers = [label for label, marker in (
            ('invalid_credentials', b'Invalid username or password'),
            ('cookie_missing', b'Cookie not found'),
            ('cookie_restart', b'cookie'),
            ('expired_page', b'Login timeout'),
            ('login_form', b'kc-form-login'),
            ('update_profile', b'kc-update-profile-form'),
            ('required_action', b'required-action'),
            ('otp_form', b'kc-otp-login-form')) if marker.lower() in login_body.lower()]
        raise RuntimeError(f'Fixture user authentication failed: HTTP {status}, markers={markers}, cookie names={[c.name for c in cookies]}')
    target = urllib.parse.urlsplit(headers.get('Location', ''))
    require(target._replace(query='', fragment='').geturl() == redirect, 'Unexpected login callback')
    params = urllib.parse.parse_qs(target.query)
    require(params.get('state') == [state] and len(params.get('code', [])) == 1, 'Invalid callback state/code')
    token_fields = {'grant_type': 'authorization_code', 'client_id': client_id,
                    'redirect_uri': redirect, 'code': params['code'][0], 'code_verifier': verifier}
    status, body, _ = request(metadata['token_endpoint'], token_fields)
    require(status == 200, 'Authorization code exchange failed')
    tokens = json.loads(body)
    require(all(tokens.get(k) for k in ('access_token', 'id_token', 'refresh_token')), 'Missing token response')
    return request, token_fields, tokens


def verify_live_login(metadata, base, user, password, subject, root, suspend_instead=False):
    request, token_fields, tokens = browser_login(metadata, base, user, password)
    def signed_time_claims(token):
        # Inspect actual provider claims in tests only; API validates the signature.
        part = token.split('.')[1]
        claims = json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
        require(all(type(claims.get(k)) is int for k in ('auth_time','iat','exp')), 'Missing numeric time claims')
        require(0 < claims['exp'] - claims['iat'] <= 300 and claims['auth_time'] <= claims['iat'] < claims['auth_time'] + 43200,
                'Unexpected provider token lifetime')
        return claims['auth_time']

    original_auth_time = signed_time_claims(tokens['access_token'])
    print('PASS: real fixture sign-in and authorization code with PKCE', flush=True)

    def probe(access, config, stage):
        env = dict(os.environ, PROBE_AUTHORITY=metadata['issuer'],
                   PROBE_ACCESS_TOKEN=access, PROBE_ID_TOKEN=tokens['id_token'],
                   PROBE_EXPECTED_SUBJECT=subject, PROBE_SESSION_STAGE=stage, **config)
        result = subprocess.run(
            ['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
             '-c', 'Release', '--no-build', '--no-restore'],
            cwd=root, env=env, capture_output=True, text=True, timeout=90)
        # Never forward arbitrary subprocess output that might include credentials.
        if result.returncode:
            raise RuntimeError('Live API bearer probe failed (exit ' + str(result.returncode) + ')')
        require('PASS: live Keycloak access token' in result.stdout, 'Probe did not report success')
        require(f'PASS: live token internal account and session eligibility ({stage})' in result.stdout,
                'Probe did not report internal session evidence')
        print('PASS: live API middleware accepted access token and denied ID/tampered/missing tokens and business access', flush=True)
        print(f'PASS: live token internal account and session eligibility ({stage}); wrong organization denied', flush=True)

    with control_fixture(root, metadata['issuer'], subject, tokens['access_token']) as (config, seed, revoke, suspend):
        probe(tokens['access_token'], config, 'unbound')
        seed()
        probe(tokens['access_token'], config, 'active')
        status, body, _ = request(metadata['token_endpoint'], {
            'grant_type': 'refresh_token', 'client_id': 'business-native', 'refresh_token': tokens['refresh_token']})
        require(status == 200, 'Refresh failed')
        refreshed = json.loads(body)
        require(refreshed.get('refresh_token') and refreshed['refresh_token'] != tokens['refresh_token'],
                'Refresh token was not rotated')
        require(signed_time_claims(refreshed['access_token']) == original_auth_time,
                'Refresh changed original authentication time')
        print('PASS: five-minute access token and original authentication instant preserved across refresh', flush=True)
        probe(refreshed['access_token'], config, 'active')
        if suspend_instead:
            suspend()
            probe(refreshed['access_token'], config, 'suspended')
        else:
            revoke()
            probe(refreshed['access_token'], config, 'revoked')
        status, body, _ = request(metadata['token_endpoint'], {
            'grant_type': 'refresh_token', 'client_id': 'business-native', 'refresh_token': tokens['refresh_token']})
        require(status == 400 and json.loads(body).get('error') == 'invalid_grant', 'Old refresh token accepted')
        status, body, _ = request(metadata['token_endpoint'], token_fields)
        require(status == 400 and json.loads(body).get('error') == 'invalid_grant', 'Authorization code replay accepted')
        print('PASS: refresh rotation, old refresh token and authorization code replay rejected', flush=True)


def verify_live_enrollment(metadata, base, user, password, subject, other_user, other_password, root, introspection_secret, otp_secret):
    _, _, tokens = browser_login(metadata, base, user, password)
    _, _, low_tokens = browser_login(metadata, base, other_user, other_password)
    actor_request, _, other_tokens = browser_login(metadata, base, other_user, other_password, otp_secret=otp_secret)
    def claims(token):
        payload = token.split('.')[1]
        return json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
    low, high = claims(low_tokens['access_token']), claims(other_tokens['access_token'])
    require(low.get('acr') != 'enrollment-mfa' and high.get('acr') == 'enrollment-mfa'
            and low.get('sub') == high.get('sub') and low.get('sid') != high.get('sid'),
            'Provider did not distinguish password-only and MFA sessions')
    print('PASS: actual Keycloak password plus OTP challenge emitted distinct enrollment MFA assurance', flush=True)
    with control_fixture(root, metadata['issuer'], subject, tokens['access_token'],
                         with_enrollment_writer=True, enrollment_actor_token=other_tokens['access_token'],
                         enrollment_low_actor_token=low_tokens['access_token']) as (config, check_state):
        env = dict(os.environ, PROBE_AUTHORITY=metadata['issuer'],
                   PROBE_ACCESS_TOKEN=tokens['access_token'],
                   PROBE_ID_TOKEN=tokens['id_token'],
                   PROBE_OTHER_ACCESS_TOKEN=other_tokens['access_token'],
                   PROBE_LOW_ACTOR_TOKEN=low_tokens['access_token'],
                   PROBE_EXPECTED_SUBJECT=subject, PROBE_INTROSPECTION_SECRET=introspection_secret, **config)

        def probe(stage):
            result = subprocess.run(
                ['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
                 '-c', 'Release', '--no-build', '--no-restore', '--', 'enrollment'],
                cwd=root, env=dict(env, PROBE_APPROVAL_STAGE=stage),
                capture_output=True, text=True, timeout=90)
            if result.returncode:
                # Report only fixed route names and numeric statuses, not raw stderr.
                import re
                match = re.search(r'Unexpected enrollment probe status: (/(?:stage|wrong-org|eligible|approve|approve-wrong-org|approve-unavailable|approve-after-logout|approve-low-mfa|approve-cancel-target|approve-pending-target|cancel|cancel-wrong-org|cancel-unknown|cancel-unavailable|cancel-pending|cancel-staged|stage-cancelled|activate|activate-wrong-org|activate-cancelled|activate-pending|activate-unavailable|activated-account|session-eligible)) (\d{3}); expected (\d{3})\.', result.stderr)
                detail = ('; ' + match[1] + ' HTTP ' + match[2] + ' expected ' + match[3]) if match else ''
                raise RuntimeError('Live enrollment probe failed at ' + stage + ' (exit ' + str(result.returncode) + ')' + detail)
            return result.stdout

        evidence = probe('active')
        for marker in (
            'PASS: live verified approver session authorized exact target, unbound actor and wrong organization refused',
            'PASS: verified live enrollment target, invalid tokens and wrong subject/organization refused; exact retry and inactive denial',
            'PASS: unavailable provider refuses approval before database write',
            'PASS: granted password-only session denied while MFA approver session accepted',
            'PASS: verified MFA cancellation, exact retry, scope and outage denial, cancelled staging and staged cancellation refused'):
            require(marker in evidence, 'Missing live enrollment evidence')
            print(marker, flush=True)

        check_state()
        marker = 'PASS: verified MFA activation, scope and outage denial, exact retry, active account without customer session'
        require(marker in probe('activate'), 'Missing live activation evidence')
        print(marker, flush=True)

        # Real provider logout, no callback applied to the disposable control DB.
        status, _, _ = actor_request(metadata['end_session_endpoint'], {
            'client_id': 'business-native', 'refresh_token': other_tokens['refresh_token']})
        require(status == 204, 'Enrollment approver provider logout failed')
        marker = 'PASS: live provider logout denies new approval and retry before local revocation'
        evidence = probe('logged-out')
        require(marker in evidence, 'Missing provider logout approval denial evidence')
        print(marker, flush=True)
        marker = 'PASS: live provider logout denies cancellation and cancellation retry before local revocation'
        require(marker in evidence, 'Missing provider logout cancellation denial evidence')
        print(marker, flush=True)
        marker = 'PASS: live provider logout denies activation retry before local revocation'
        require(marker in evidence, 'Missing provider logout activation denial evidence')
        print(marker, flush=True)
