"""Real owner MFA prerequisite; disposable browser, provider and control DB."""
import json
import os
import subprocess
import time

from admin_identity_fixture import claims
from live_identity_login import browser_login, require
from live_session_fixture import control_fixture


def verify_owner_identity(base, root, business, user, password, subject, otp,
                          employee_user, employee_password, introspection_secret):
    _, _, low = browser_login(business, base, user, password, requested_acr='1')
    low_claims = claims(low['access_token'])
    require(low_claims['sub'] == subject and low_claims.get('acr') != 'enrollment-mfa',
            'Owner password-only fixture assurance mismatch')
    _, _, employee = browser_login(business, base, employee_user, employee_password)
    with control_fixture(root, business['issuer'], subject, low['access_token'],
                         owner_mfa=True) as (config, designate, assert_no_owner_session, revoke_owner):
        def probe(stage, marker, high=None):
            result = subprocess.run(['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
                '-c', 'Release', '--no-build', '--no-restore', '--', 'owner-identity'],
                cwd=root, env=dict(os.environ, **config, PROBE_AUTHORITY=business['issuer'],
                    PROBE_INTROSPECTION_SECRET=introspection_secret, PROBE_OWNER_STAGE=stage,
                    PROBE_OWNER_LOW=low['access_token'], PROBE_OWNER_EMPLOYEE=employee['access_token'],
                    PROBE_OWNER_HIGH=(high or low)['access_token'], PROBE_OWNER_ID=(high or low)['id_token']),
                capture_output=True, text=True, timeout=90)
            if result.returncode:
                import re
                match = re.search(r'Owner probe (/[a-z-]+) HTTP (\d{3}) expected (\d{3})', result.stderr)
                detail = ('; ' + match[1] + ' HTTP ' + match[2] + ' expected ' + match[3]) if match else ''
                raise RuntimeError('Owner MFA probe failed at ' + stage + ' (exit ' + str(result.returncode) + ')' + detail)
            require(marker in result.stdout, 'Missing owner MFA evidence: ' + stage)
            print(marker, flush=True)

        probe('before-designation', 'PASS: actual password-only customer session eligible before owner designation')
        designate()
        probe('password-denied', 'PASS: actual password-only owner token denied after designation')
        assert_no_owner_session()
        # The provider auth_time has one-second resolution. Ensure the fresh
        # interactive login starts strictly after the trusted designation.
        time.sleep(1.1)
        high_request, _, high = browser_login(business, base, user, password, otp)
        original = claims(high['access_token'])
        require(original['sub'] == subject and original['sid'] != low_claims['sid']
                and original['auth_time'] > low_claims['auth_time']
                and original['acr'] == 'enrollment-mfa' and original['exp'] - original['iat'] <= 300,
                'Fresh owner MFA claim mismatch')
        probe('fresh', 'PASS: actual owner password plus OTP issued exact scoped session; wrong scope and outage denied', high)
        # Exercise the shared native coordinator and actual OIDC exchange.
        # Token output is a private captured pipe; never print it or stderr.
        rotation = subprocess.run(['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
            '-c', 'Release', '--no-build', '--no-restore', '--', 'native-refresh'],
            cwd=root, env=dict(os.environ, PROBE_AUTHORITY=business['issuer'],
                PROBE_NATIVE_ACCESS=high['access_token'], PROBE_NATIVE_REFRESH=high['refresh_token']),
            capture_output=True, text=True, timeout=90)
        require(rotation.returncode == 0, 'Actual native rotating refresh failed')
        try:
            refreshed = json.loads(rotation.stdout)
        except ValueError:
            raise RuntimeError('Invalid native fixture private response') from None
        refreshed['id_token'] = high['id_token']
        print('PASS: shared native refresh coordinator used actual Keycloak endpoint and verified discovery keys', flush=True)
        current = claims(refreshed['access_token'])
        require(current['sub'] == subject and current['sid'] == original['sid']
                and current['auth_time'] == original['auth_time'] and current['acr'] == original['acr']
                and current['exp'] - current['iat'] <= 300 and refreshed['refresh_token'] != high['refresh_token'],
                'Owner refresh changed original authentication or assurance')
        probe('refreshed', 'PASS: actual owner rotating refresh retained original local session and assurance', refreshed)
        status, _, _ = high_request(business['end_session_endpoint'], {
            'client_id': 'business-native', 'refresh_token': refreshed['refresh_token']})
        require(status == 204, 'Owner provider logout failed')
        probe('provider-logout', 'PASS: actual owner provider logout denied protected access before local revocation', refreshed)
        revoke_owner()
        probe('local-revoked', 'PASS: actual owner revoked session denied without revival', refreshed)
