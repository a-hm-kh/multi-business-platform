"""Disposable MFA step-up configuration; no production users or credentials."""
import json
import secrets
import uuid


def configure_mfa_fixture(realm, actor):
    # Explicit LoA conditions: password is level 1; OTP is required for level 2.
    # No static ACR mapper or caller-supplied role confers the higher level.
    def execution(authenticator, priority, config=None):
        value = dict(authenticator=authenticator, authenticatorFlow=False,
                     requirement='REQUIRED', priority=priority, userSetupAllowed=False)
        if config is not None:
            value['authenticatorConfig'] = config
        return value

    def subflow(alias, priority):
        return dict(flowAlias=alias, authenticatorFlow=True, requirement='CONDITIONAL',
                    priority=priority, userSetupAllowed=False)

    def flow(alias, top, executions):
        return dict(alias=alias, providerId='basic-flow', topLevel=top,
                    builtIn=False, authenticationExecutions=executions)

    realm['attributes'] = dict(realm.get('attributes', {}), **{
        'acr.loa.map': json.dumps({'enrollment-mfa': 2})})
    realm['authenticatorConfig'] = [
        dict(alias='fixture-level-1', config={'loa-condition-level': '1', 'loa-max-age': '43200'}),
        dict(alias='fixture-level-2', config={'loa-condition-level': '2', 'loa-max-age': '0'})]
    realm['authenticationFlows'] = [
        flow('fixture step-up browser', True, [
            dict(execution('auth-cookie', 10), requirement='ALTERNATIVE'),
            dict(subflow('fixture auth forms', 20), requirement='ALTERNATIVE')]),
        flow('fixture auth forms', False, [
            subflow('fixture password', 10), subflow('fixture otp', 20)]),
        flow('fixture password', False, [
            execution('conditional-level-of-authentication', 10, 'fixture-level-1'),
            execution('auth-username-password-form', 20)]),
        flow('fixture otp', False, [
            execution('conditional-level-of-authentication', 10, 'fixture-level-2'),
            execution('auth-otp-form', 20)])]
    realm['browserFlow'] = 'fixture step-up browser'
    return add_fixture_otp(actor)


def add_fixture_otp(actor):
    # Independent random seed and credential ID per disposable actor. Never
    # reuse a previously consumed TOTP or relax provider replay protection.
    secret = secrets.token_hex(20)
    actor['credentials'].append({
        'id': str(uuid.uuid4()), 'type': 'otp', 'userLabel': 'Disposable integration OTP',
        'secretData': json.dumps({'value': secret}),
        'credentialData': json.dumps({'digits': 6, 'counter': 0, 'period': 30,
                                      'algorithm': 'HmacSHA1', 'subType': 'totp'})})
    return secret
