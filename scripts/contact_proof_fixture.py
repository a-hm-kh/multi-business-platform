"""Actual SMTP contact possession and signed-session proof in disposable services."""
import json
import os
import re
import subprocess
import urllib.request

from live_identity_login import browser_login, require
from live_session_fixture import control_fixture
from security_mail_capture import mail_capture


def verify_initial_contact_proof(base, root, metadata, user, password, subject,
                                 other_user, other_password, email, introspection_secret):
    _, _, tokens = browser_login(metadata, base, user, password)
    _, _, peer = browser_login(metadata, base, user, password)
    _, _, other = browser_login(metadata, base, other_user, other_password)
    with control_fixture(root, metadata['issuer'], subject, tokens['access_token'],
                         contact_proof=(email, peer['access_token'], other['access_token'])) as (config, state):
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
