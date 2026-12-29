"""Actual local SMTP transfer and PostgreSQL outbox lease acceptance."""
import os
import subprocess

from live_identity_login import browser_login, require
from live_session_fixture import control_fixture
from security_mail_capture import mail_capture


def verify_security_notification(base, root, metadata, user, password, subject):
    _, _, tokens = browser_login(metadata, base, user, password)
    with control_fixture(root, metadata['issuer'], subject, tokens['access_token'],
                         notification_test=True) as (config, state, expire_lease):
        with mail_capture() as (port, _, messages, refused):
            def probe(expected):
                result = subprocess.run(['dotnet', 'run', '--project', str(root / 'tests/Platform.LiveIdentity.Probe'),
                    '-c', 'Release', '--no-build', '--no-restore', '--', 'security-notification'],
                    cwd=root, env=dict(os.environ, **config, PROBE_MAIL_PORT=str(port)),
                    capture_output=True, text=True, timeout=90)
                require(result.returncode == 0 and result.stdout.strip() == expected,
                        'Unexpected notification worker outcome: expected ' + expected)
            require(state() == '1|0|0|0', 'Unexpected initial notification state')
            refused.set()
            probe('Pending')
            require(state() == '1|1|0|1' and messages.empty(), 'Refused SMTP was acknowledged')
            probe('Empty')
            require(state() == '1|1|0|1', 'Active lease retried')
            expire_lease()
            refused.clear()
            probe('Delivered')
            require(state() == '1|2|1|0', 'Accepted SMTP was not acknowledged')
            recipient, subject_line, body = messages.get(timeout=5)
            require(recipient == 'recipient@example.invalid' and subject_line == 'SHIFT account security notice'
                    and 'Your account password was changed.' in body and 'Reference:' in body,
                    'Security notification envelope or template mismatch')
            probe('Empty')
            require(messages.empty(), 'Acknowledged notice delivered again')
