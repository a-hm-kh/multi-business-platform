"""Real provider timeout and reauthentication test; isolated short-lived test realm only."""
import base64
import json
import time

from live_identity_login import browser_login, require


def token_identity(token):
    payload = token.split('.')[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
    require(isinstance(claims.get('sid'), str) and claims['sid'], 'Missing provider session')
    require(type(claims.get('auth_time')) is int, 'Missing authentication instant')
    return claims['iss'], claims['sub'], claims['sid'], claims['auth_time']


def verify_provider_boundary(metadata, base, user, password, subject):
    # This realm is imported only in a temporary directory, never in the application.
    require(metadata['issuer'] == base + '/realms/renewal-fixture', 'Unexpected renewal fixture realm')
    request, _, tokens = browser_login(metadata, base, user, password)
    identity = token_identity(tokens['access_token'])
    require(identity[:2] == (metadata['issuer'], subject), 'Unexpected renewal fixture subject')
    start = time.monotonic()
    successful = 0
    # Refresh repeatedly, including while no business interaction occurs.
    # An absolute SSO deadline must eventually win despite successful rotation.
    while time.monotonic() - start < 100:
        time.sleep(3)
        status, body, _ = request(metadata['token_endpoint'], {
            'grant_type': 'refresh_token', 'client_id': 'business-native',
            'refresh_token': tokens['refresh_token']})
        if status == 400:
            require(json.loads(body).get('error') == 'invalid_grant', 'Unexpected renewal error')
            break
        require(status == 200, 'Unexpected provider renewal response')
        updated = json.loads(body)
        require(updated.get('refresh_token') and updated['refresh_token'] != tokens['refresh_token'],
                'Refresh token not rotated in boundary test')
        require(token_identity(updated['access_token']) == identity, 'Renewal changed original session identity')
        tokens = updated
        successful += 1
    else:
        raise RuntimeError('Short absolute provider timeout did not reject renewal')
    require(successful >= 1, 'No successful renewal before provider deadline')
    print('PASS: real provider refresh during inactivity and finite absolute timeout despite rotation', flush=True)

    # A new interactive sign-in, not reuse of credentials by application code.
    request, _, new_tokens = browser_login(metadata, base, user, password)
    new_identity = token_identity(new_tokens['access_token'])
    require(new_identity[:2] == identity[:2] and new_identity[2] != identity[2] and
            new_identity[3] > identity[3], 'Reauthentication did not create a fresh provider session')
    print('PASS: same account reauthenticates with a new provider session after expiration', flush=True)

    # Test the provider's native refresh-token logout contract. This is not a
    # backchannel notification and does not revoke our internal binding by itself.
    status, _, _ = request(metadata['end_session_endpoint'], {
        'client_id': 'business-native', 'refresh_token': new_tokens['refresh_token']})
    require(status == 204, 'Provider logout failed')
    status, body, _ = request(metadata['token_endpoint'], {
        'grant_type': 'refresh_token', 'client_id': 'business-native',
        'refresh_token': new_tokens['refresh_token']})
    require(status == 400 and json.loads(body).get('error') == 'invalid_grant',
            'Logged-out provider session still refreshes')
    print('PASS: actual provider logout prevents subsequent refresh', flush=True)
