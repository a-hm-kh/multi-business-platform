"""Reopen only the disposable administrator client with its tested minimum MFA."""
from contextlib import contextmanager
import json
import urllib.parse
import urllib.request
import urllib.error
from live_identity_login import require, NoRedirect
from recovery_dispatch_fixture import verify_recovery_dispatch


@contextmanager
def disposable_administrator_client(base, bootstrap_password):
    require(base.startswith('http://127.0.0.1:'), 'Administrator recovery requires loopback')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    def request(method, path, token=None, fields=None, form=False):
        headers = {'Authorization': 'Bearer ' + token} if token else {}
        data = None
        if fields is not None:
            data = urllib.parse.urlencode(fields).encode('ascii') if form else json.dumps(fields).encode('utf-8')
            headers['Content-Type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
        try:
            response = opener.open(urllib.request.Request(base + path, method=method, headers=headers, data=data), timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            payload = response.read(262145)
            require(len(payload) <= 262144, 'Administrator recovery setup response too large')
            return response.status, payload
    def bootstrap():
        status, payload = request('POST', '/realms/master/protocol/openid-connect/token', fields={
            'grant_type': 'password', 'client_id': 'admin-cli', 'username': 'local-bootstrap',
            'password': bootstrap_password}, form=True)
        require(status == 200, 'Administrator recovery setup authentication failed')
        return json.loads(payload)['access_token']
    token = bootstrap()
    realm = '/admin/realms/platform-admin'
    status, payload = request('GET', realm + '/clients?clientId=platform-admin-native', token)
    require(status == 200, 'Administrator recovery client lookup failed')
    clients = json.loads(payload)
    require(len(clients) == 1 and clients[0].get('clientId') == 'platform-admin-native'
            and clients[0].get('enabled') is False, 'Unexpected administrator recovery client')
    client = clients[0]
    path = realm + '/clients/' + client['id']
    require(client.get('attributes', {}).get('minimum.acr.value') == 'enrollment-mfa'
            and client.get('attributes', {}).get('default.acr.values') == 'enrollment-mfa',
            'Administrator recovery requires existing minimum MFA')
    client['enabled'] = True
    require(request('PUT', path, token, client)[0] == 204, 'Disposable administrator recovery enable failed')
    try:
        yield request, bootstrap
    finally:
        token = bootstrap()
        status, payload = request('GET', path, token)
        require(status == 200, 'Administrator recovery client cleanup lookup failed')
        current = json.loads(payload)
        require(current.get('id') == client['id'] and current.get('clientId') == 'platform-admin-native',
                'Unexpected administrator recovery cleanup target')
        current['enabled'] = False
        require(request('PUT', path, token, current)[0] == 204, 'Administrator recovery client cleanup failed')
        status, payload = request('GET', path, token)
        require(status == 200 and json.loads(payload).get('enabled') is False,
                'Administrator recovery disabled client readback failed')
    
def verify_administrator_recovery(base, root, metadata, bootstrap_password, user, password, subject, otp,
                                  mailbox, introspection_secret, operator):
    with disposable_administrator_client(base, bootstrap_password):
        verify_recovery_dispatch(base, root, metadata, bootstrap_password, user, password, subject,
                                 mailbox, introspection_secret, administrator=(otp, *operator))
    print('PASS: disposable administrator recovery client disabled again after verified minimum MFA', flush=True)
