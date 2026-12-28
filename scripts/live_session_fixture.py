"""Disposable control DB for live token-to-internal-session integration tests only."""
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import uuid

from restore_logout_fixture import quarantined_restore
from independent_recovery_fixture import verify_independent_recovery


@contextmanager
def control_fixture(root, issuer, subject, token, with_receipt_writer=False, with_enrollment_writer=False, enrollment_actor_token=None, enrollment_low_actor_token=None, with_reservation_writer=False, admin_grant=None, admin_reactivated=False, admin_logout=False, admin_management=False, owner_mfa=False, notification_test=False, recovery_dispatch=None, recovery_owner=False, recovery_admin=None, contact_proof=None, security_event=None):
    # Decoding here is solely to construct fixture records. The API independently
    # verifies signatures, claims, lifetime and audience before using any identity.
    part = token.split('.')[1]
    claims = json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
    if claims.get('iss') != issuer or claims.get('sub') != subject:
        raise RuntimeError('Unexpected fixture token identity')
    sid = claims.get('sid')
    auth = claims.get('auth_time')
    if type(auth) is not int or auth <= 0:
        raise RuntimeError('Missing signed fixture authentication instant')
    if not isinstance(sid, str) or not sid or len(sid) > 512:
        raise RuntimeError('Missing fixture provider session')
    account, org, session, other_org = (str(uuid.uuid4()) for _ in range(4))
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('COMPOSE_', 'PLATFORM_'))}
    passwords = {f'PLATFORM_{role}_PASSWORD': secrets.token_hex(32)
                 for role in ('BOOTSTRAP', 'MIGRATOR', 'RUNTIME')}
    env.update(passwords)
    # This gate may only target a local Docker Engine.
    endpoint = env.get('DOCKER_HOST') if not env.get('DOCKER_CONTEXT') else None
    if not endpoint:
        result = subprocess.run(['docker', 'context', 'inspect', '--format',
                                 '{{.Endpoints.docker.Host}}'], env=env, capture_output=True,
                                text=True, timeout=15, check=True)
        endpoint = result.stdout.strip()
    if not endpoint.startswith(('unix://', 'npipe://')):
        raise RuntimeError('Use a local Docker Engine')

    with tempfile.TemporaryDirectory(prefix='livecontrol-') as tmp:
        work = Path(tmp)
        shutil.copy2(root / 'compose.yaml', work)
        shutil.copytree(root / 'database/platform/migrations', work / 'database/platform/migrations')
        shutil.copytree(root / 'infrastructure/postgres', work / 'infrastructure/postgres')
        # A randomly allocated loopback port exists only in this temporary override.
        # The regular Compose stack is unchanged and never publishes its DB port.
        override = work / 'probe.override.yaml'
        override.write_text('services:\n  postgres:\n    ports:\n      - "127.0.0.1::5432"\nnetworks:\n  database:\n    internal: false\n', encoding='utf-8')
        empty_env = work / 'empty.env'
        empty_env.touch()
        prefix = ['docker', 'compose', '--env-file', str(empty_env),
                  '-p', 'livecontrol' + uuid.uuid4().hex[:12],
                  '-f', str(work / 'compose.yaml'), '-f', str(override)]

        def run(*args, input_text=None, timeout=180):
            result = subprocess.run([*prefix, *args], cwd=work, env=env,
                                    input=input_text, capture_output=True, text=True, timeout=timeout)
            if result.returncode:
                # Do not log SQL, token claims, credential values or container output.
                raise RuntimeError('Disposable control fixture command failed: ' + args[0])
            return result.stdout.strip()

        def sql(statement, *values):
            return run('exec', '-T', 'postgres', 'sh', '-ec',
                'export PGPASSWORD="$PLATFORM_MIGRATOR_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_migrator -d platform_control -v ON_ERROR_STOP=1 -Atq "$@"',
                'sh', '-v', 'issuer=' + issuer, '-v', 'subject=' + subject, '-v', 'sid=' + sid,
                '-v', 'account=' + account, '-v', 'org=' + org, '-v', 'session=' + session,
                '-v', 'other_org=' + other_org, '-v', 'auth=' + str(auth), *values, input_text=statement)

        def seed():
            sql("""
BEGIN;
INSERT INTO control.identity_accounts(id,is_active) VALUES (:'account',true);
INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
VALUES (:'org','Live fixture A','restaurant','active','USD','UTC','en'),
       (:'other_org','Live fixture B','restaurant','active','USD','UTC','en');
INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES (:'account',:'org',true);
INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES (:'issuer',:'subject',:'account',true);
INSERT INTO control.customer_sessions(id,account_id,organization_id,issued_at,expires_at,authenticated_at)
VALUES (:'session',:'account',:'org',clock_timestamp(),to_timestamp(:'auth'::double precision)+interval '12 hours',to_timestamp(:'auth'::double precision));
INSERT INTO control.customer_session_bindings(issuer,subject,provider_session_id,account_id,session_id)
VALUES (:'issuer',:'subject',:'sid',:'account',:'session');
COMMIT;
""")

        def revoke():
            sql("UPDATE control.customer_sessions SET revoked_at=now() WHERE id=:'session';")

        def suspend():
            sql("UPDATE control.identity_accounts SET is_active=false WHERE id=:'account';")

        try:
            run('up', '-d', '--wait', 'postgres', timeout=300)
            run('run', '--rm', 'migrate')
            address = run('port', 'postgres', '5432')
            host, port = address.rsplit(':', 1)
            if host != '127.0.0.1' or not port.isdecimal():
                raise RuntimeError('Unexpected disposable database binding')
            config = {
                'PROBE_CONTROL_CONNECTION': f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_runtime;Password={passwords["PLATFORM_RUNTIME_PASSWORD"]};SSL Mode=Disable',
                'PROBE_EXPECTED_ACCOUNT': account, 'PROBE_EXPECTED_ORGANIZATION': org,
                'PROBE_EXPECTED_SESSION': session, 'PROBE_OTHER_ORGANIZATION': other_org,
            }
            if recovery_admin is not None:
                email, operator_subject = recovery_admin
                if not issuer.endswith('/realms/platform-admin') or subject == operator_subject:
                    raise RuntimeError('Invalid administrator recovery fixture scope')
                recovery = str(uuid.uuid4())
                roles = {
                    'platform_admin_session_runtime': (
                        'PROBE_ADMIN_SESSION_CONNECTION',
                        'control.issue_platform_administrator_session(text,text,text,timestamptz),'
                        'control.resolve_platform_administrator_session(text,text,text,timestamptz)'),
                    'platform_recovery_start_runtime': (
                        'PROBE_RECOVERY_START_CONNECTION',
                        'control.resolve_recovery_start_target(text,text,text,timestamptz,text,text),'
                        'control.begin_verified_identity_recovery(uuid,text,text,text,timestamptz,text,text,text,uuid)'),
                    'platform_recovery_dispatch_runtime': (
                        'PROBE_RECOVERY_DISPATCH_CONNECTION',
                        'control.claim_next_identity_recovery_dispatch(text),control.observe_identity_recovery_dispatch(uuid,text,text)'),
                    'platform_recovery_completion_runtime': (
                        'PROBE_RECOVERY_COMPLETION_CONNECTION',
                        'control.complete_identity_recovery(uuid,text,text,timestamptz,boolean,text,uuid,timestamptz)'),
                }
                statements = ['BEGIN;']
                for role, (key, functions) in roles.items():
                    secret = secrets.token_hex(32)
                    statements.extend([
                        f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{secret}';",
                        f'GRANT CONNECT ON DATABASE platform_control TO {role};',
                        f'GRANT USAGE ON SCHEMA control TO {role};',
                        f'GRANT EXECUTE ON FUNCTION {functions} TO {role};'])
                    config[key] = (f'Host=127.0.0.1;Port={port};Database=platform_control;'
                                   f'Username={role};Password={secret};SSL Mode=Disable')
                statements.append('COMMIT;')
                run('exec', '-T', 'postgres', 'sh', '-ec',
                    'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
                    input_text='\n'.join(statements))
                # Trusted fixture grant/contact only. Both real local MFA
                # sessions and recovery start must use verified HTTP adapters.
                evidence = sql("""BEGIN;
INSERT INTO control.platform_administrator_grants(issuer,subject,is_active)
 VALUES(:'issuer',:'subject',true),(:'issuer',:'operator',true);
INSERT INTO control.platform_recovery_operator_grants(grant_id,scope_id)
 SELECT id,'00000000-0000-0000-0000-000000000000'::uuid FROM control.platform_administrator_grants
 WHERE issuer=:'issuer' AND subject=:'operator';
SELECT control.record_initial_verified_security_contact(:'issuer',:'subject',:'email',gen_random_uuid());
COMMIT;""", '-v', 'operator=' + operator_subject, '-v', 'email=' + email)
                if evidence != 't':
                    raise RuntimeError('Administrator recovery grant or contact fixture failed')
                config['PROBE_RECOVERY_ID'] = recovery
                config['PROBE_RECOVERY_SUBJECT'] = subject
                config['PROBE_OPERATOR_SUBJECT'] = operator_subject
                def state():
                    return sql("""SELECT
 (SELECT count(*) FROM control.identity_recovery_cases WHERE dispatch_started_at IS NOT NULL),
 (SELECT count(*) FROM control.identity_recovery_cases WHERE dispatch_observed_at IS NOT NULL),
 (SELECT count(*) FROM control.identity_recovery_cases WHERE completed_at IS NOT NULL),
 (SELECT count(*) FROM control.platform_administrator_sessions s JOIN control.platform_administrator_grants g ON g.id=s.grant_id
 WHERE g.issuer=:'issuer' AND g.subject=:'subject' AND s.revoked_at IS NULL);""")
                yield config, state
                if state() != '1|1|1|1':
                    raise RuntimeError('Administrator recovery final state mismatch')
                exact = sql("""SELECT
 (SELECT count(*) FROM control.identity_recovery_cases r JOIN control.platform_administrator_sessions actor ON actor.id=r.actor_session_id
 JOIN control.platform_administrator_grants g ON g.id=actor.grant_id
 WHERE r.id=:'recovery' AND r.issuer=:'issuer' AND r.subject=:'subject' AND g.subject=:'operator'
 AND r.scope_id='00000000-0000-0000-0000-000000000000' AND actor.revoked_at IS NULL
 AND r.credential_observed_created_at>r.dispatch_started_at AND r.credential_observed_created_at<r.completion_auth),
 (SELECT count(*) FROM control.platform_administrator_sessions s JOIN control.platform_administrator_grants g ON g.id=s.grant_id
 WHERE g.issuer=:'issuer' AND g.subject=:'subject' AND s.revoked_at IS NOT NULL),
 (SELECT count(*) FROM control.platform_administrator_sessions s JOIN control.platform_administrator_grants g ON g.id=s.grant_id
 WHERE g.issuer=:'issuer' AND g.subject=:'subject' AND s.revoked_at IS NULL
 AND s.authenticated_at>g.credential_reauthenticate_after AND s.expires_at=s.authenticated_at+interval '12 hours'),
 (SELECT count(*) FROM control.identity_security_audit WHERE issuer=:'issuer' AND subject=:'subject'),
 (SELECT count(*) FROM control.identity_security_notifications),
 (SELECT count(*) FROM control.customer_sessions);""", '-v', 'recovery=' + recovery, '-v', 'operator=' + operator_subject)
                if exact != '1|1|1|2|2|0':
                    raise RuntimeError('Administrator recovery exact actor, cutoff, audit or realm isolation mismatch')
                print('PASS: actual administrator recovery preserves independent operator, revokes prior target session and issues only fresh MFA session with exact deadline and notices', flush=True)
                return
            if recovery_dispatch is not None:
                baseline, email = recovery_dispatch
                seed()
                # Ordinary issuance requires an already activated provider-backed
                # enrollment. Seed its historical evidence explicitly for this
                # isolated recovery test; do not broaden the issuance capability.
                # A distinct historical approver has no active session or grant.
                sql("""BEGIN;
SELECT gen_random_uuid() AS historical_actor,gen_random_uuid() AS historical_session,gen_random_uuid() AS historical_request, transaction_timestamp()-interval '2 hours' AS historical_auth \\gset
INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(:'historical_actor',:'org',false);
INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(:'historical_actor',:'org',false);
INSERT INTO control.customer_sessions(id,account_id,organization_id,issued_at,expires_at,authenticated_at,revoked_at)
VALUES(:'historical_session',:'historical_actor',:'org',:'historical_auth'::timestamptz,
 :'historical_auth'::timestamptz+interval '12 hours',:'historical_auth'::timestamptz,transaction_timestamp()-interval '1 hour');
INSERT INTO control.approved_enrollments(request_id,organization_id,approved_by,approved_at,expires_at,
 target_issuer,target_subject,approved_session_id,staged_at,account_id,issuer,subject,
 activated_at,activated_by,activated_session_id)
VALUES(:'historical_request',:'org',:'historical_actor',clock_timestamp()-interval '110 minutes',clock_timestamp()+interval '22 hours',
 :'issuer',:'subject',:'historical_session',clock_timestamp()-interval '100 minutes',:'account',:'issuer',:'subject',
 clock_timestamp()-interval '90 minutes',:'historical_actor',:'historical_session');
INSERT INTO control.provider_enrollment_reservations(request_id,organization_id,ownership_nonce,issuer,reserved_by,
 reserved_session_id,reserved_at,expires_at,provider_subject,bound_at,bound_session_id,approval_request_id)
SELECT request_id,organization_id,gen_random_uuid(),issuer,approved_by,approved_session_id,
 approved_at-interval '1 minute',expires_at,subject::uuid,approved_at,approved_session_id,request_id
 FROM control.approved_enrollments WHERE request_id=:'historical_request';
COMMIT;""")
                dispatch_password = secrets.token_hex(32)
                owner_writer_password = secrets.token_hex(32)
                completion_password = secrets.token_hex(32)
                issuance_password = secrets.token_hex(32)
                run('exec', '-T', 'postgres', 'sh', '-ec',
                    'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
                    input_text=f"""BEGIN;
CREATE ROLE platform_recovery_dispatch_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{dispatch_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_recovery_dispatch_runtime;
GRANT USAGE ON SCHEMA control TO platform_recovery_dispatch_runtime;
GRANT EXECUTE ON FUNCTION control.claim_next_identity_recovery_dispatch(text),control.observe_identity_recovery_dispatch(uuid,text,text) TO platform_recovery_dispatch_runtime;
CREATE ROLE platform_owner_session_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{owner_writer_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_owner_session_runtime;
GRANT USAGE ON SCHEMA control TO platform_owner_session_runtime;
GRANT EXECUTE ON FUNCTION control.issue_owner_customer_session(text,text,text,uuid,timestamptz) TO platform_owner_session_runtime;
CREATE ROLE platform_recovery_completion_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{completion_password}';
CREATE ROLE platform_account_management_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{issuance_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_recovery_completion_runtime,platform_account_management_runtime;
GRANT USAGE ON SCHEMA control TO platform_recovery_completion_runtime,platform_account_management_runtime;
GRANT EXECUTE ON FUNCTION control.complete_identity_recovery(uuid,text,text,timestamptz,boolean,text,uuid,timestamptz) TO platform_recovery_completion_runtime;
GRANT EXECUTE ON FUNCTION control.issue_ordinary_customer_session(uuid,text,text,text,timestamptz) TO platform_account_management_runtime;
COMMIT;""")
                config['PROBE_RECOVERY_DISPATCH_CONNECTION'] = (
                    f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_recovery_dispatch_runtime;Password={dispatch_password};SSL Mode=Disable')
                config['PROBE_RECOVERY_COMPLETION_CONNECTION'] = (
                    f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_recovery_completion_runtime;Password={completion_password};SSL Mode=Disable')
                config['PROBE_ACCOUNT_MANAGEMENT_CONNECTION'] = (
                    f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_account_management_runtime;Password={issuance_password};SSL Mode=Disable')
                recovery = str(uuid.uuid4())
                admin_issuer = issuer.removesuffix('/business') + '/platform-admin'
                config['PROBE_RECOVERY_OWNER'] = '1' if recovery_owner else '0'
                config['PROBE_OWNER_CONNECTION'] = (
                    f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_owner_session_runtime;Password={owner_writer_password};SSL Mode=Disable')
                if recovery_owner:
                    sql("UPDATE control.identity_accounts SET owner_mfa_required_since=clock_timestamp() WHERE id=:'account';")
                # Scoped actor/session and verified contact are seeded by trusted
                # fixture SQL only; actual provider dispatch uses its own role.
                def begin_recovery():
                    result = sql("""BEGIN;
INSERT INTO control.platform_administrator_grants(issuer,subject,is_active) VALUES(:'admin_issuer','fixture-recovery-operator',true);
INSERT INTO control.platform_recovery_operator_grants(grant_id,scope_id)
 SELECT id,:'org'::uuid FROM control.platform_administrator_grants WHERE issuer=:'admin_issuer' AND subject='fixture-recovery-operator';
SELECT control.issue_platform_administrator_session(:'admin_issuer','fixture-recovery-operator','fixture-recovery-device',date_trunc('second',transaction_timestamp())) IS NOT NULL;
SELECT control.record_initial_verified_security_contact(:'issuer',:'subject',:'email',gen_random_uuid());
SELECT control.begin_identity_recovery(:'recovery',:'admin_issuer','fixture-recovery-operator','fixture-recovery-device',
 date_trunc('second',transaction_timestamp()),:'issuer',:'subject',:'baseline');
COMMIT;""", '-v', 'admin_issuer=' + admin_issuer, '-v', 'email=' + email,
                        '-v', 'recovery=' + recovery, '-v', 'baseline=' + baseline)
                    if result != 't\nt\nt':
                        raise RuntimeError('Scoped recovery fixture setup failed')
                if not recovery_owner:
                    begin_recovery()
                config['PROBE_RECOVERY_ID'] = recovery
                def state():
                    return sql("""SELECT
 (SELECT count(*) FROM control.identity_recovery_cases WHERE dispatch_started_at IS NOT NULL),
 (SELECT count(*) FROM control.identity_recovery_cases WHERE dispatch_observed_at IS NOT NULL),
 (SELECT count(*) FROM control.identity_recovery_cases WHERE completed_at IS NOT NULL),
 (SELECT count(*) FROM control.customer_sessions WHERE revoked_at IS NULL);""")
                yield config, state, begin_recovery
                if state() != '1|1|1|1':
                    raise RuntimeError('Recovery completion evidence mismatch')
                exact = sql("""SELECT
 (SELECT count(*) FROM control.identity_recovery_cases WHERE credential_observed_created_at>dispatch_started_at
 AND credential_observed_created_at<completion_auth AND completed_at>=completion_auth),
 (SELECT count(*) FROM control.customer_sessions s JOIN control.identity_accounts a ON a.id=s.account_id
 WHERE s.revoked_at IS NULL AND s.authenticated_at>a.credential_reauthenticate_after
 AND s.expires_at=s.authenticated_at+interval '12 hours'),
 (SELECT count(*) FROM control.identity_security_audit WHERE kind IN ('recovery_started','recovery_completed')),
 (SELECT count(*) FROM control.identity_security_notifications);""")
                if exact != '1|1|2|2':
                    raise RuntimeError('Recovery final cutoff, audit or notification evidence mismatch')
                if recovery_owner:
                    owner_exact = sql("""SELECT
 (SELECT count(*) FROM control.customer_sessions s WHERE s.account_id=:'account' AND s.owner_mfa_verified AND s.revoked_at IS NOT NULL),
 (SELECT count(*) FROM control.customer_sessions s JOIN control.identity_accounts a ON a.id=s.account_id
 WHERE s.account_id=:'account' AND s.owner_mfa_verified AND s.revoked_at IS NULL
 AND s.authenticated_at>a.owner_mfa_required_since AND s.authenticated_at>a.credential_reauthenticate_after
 AND s.expires_at=s.authenticated_at+interval '12 hours'),
 (SELECT count(*) FROM control.customer_sessions WHERE account_id=:'account' AND NOT owner_mfa_verified AND revoked_at IS NULL);""")
                    if owner_exact != '1|1|0':
                        raise RuntimeError('Owner recovery assurance or prior-session revocation evidence mismatch')
                    print('PASS: actual owner recovery revoked prior MFA session and issued only fresh MFA session with exact deadline and notices', flush=True)
                print('PASS: actual provider recovery completion, fresh local session, exact security audit and durable notices', flush=True)
                return
            if contact_proof is not None:
                email, peer_token, other_token, actor_token, actor_issuer = contact_proof
                seed()
                def fixture_claims(value):
                    part = value.split('.')[1]
                    data = json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
                    if data.get('iss') != issuer or not isinstance(data.get('sid'), str) or type(data.get('auth_time')) is not int:
                        raise RuntimeError('Invalid contact proof fixture token')
                    return data
                peer, other = fixture_claims(peer_token), fixture_claims(other_token)
                part = actor_token.split('.')[1]
                actor = json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
                if actor.get('iss') != actor_issuer or not actor_issuer.endswith('/realms/platform-admin') or actor.get('acr') != 'enrollment-mfa':
                    raise RuntimeError('Invalid contact approval actor fixture')
                if peer.get('sub') != subject or peer['sid'] == sid or other.get('sub') == subject:
                    raise RuntimeError('Contact proof fixture requires independent sessions and subjects')
                candidate, other_candidate, other_account = (str(uuid.uuid4()) for _ in range(3))
                proof_password = secrets.token_hex(32)
                approval_password = secrets.token_hex(32)
                admin_session_password = secrets.token_hex(32)
                run('exec', '-T', 'postgres', 'sh', '-ec',
                    'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
                    input_text=f"""BEGIN;
CREATE ROLE platform_admin_session_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{admin_session_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_admin_session_runtime;
GRANT USAGE ON SCHEMA control TO platform_admin_session_runtime;
GRANT EXECUTE ON FUNCTION control.issue_platform_administrator_session(text,text,text,timestamptz),control.resolve_platform_administrator_session(text,text,text,timestamptz) TO platform_admin_session_runtime;
CREATE ROLE platform_contact_approval_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{approval_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_contact_approval_runtime;
GRANT USAGE ON SCHEMA control TO platform_contact_approval_runtime;
GRANT EXECUTE ON FUNCTION control.resolve_initial_contact_approver(text,text,text,timestamptz,text,text),control.approve_initial_security_contact(uuid,text,text,text,timestamptz,text,text,text) TO platform_contact_approval_runtime;
CREATE ROLE platform_contact_proof_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{proof_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_contact_proof_runtime;
GRANT USAGE ON SCHEMA control TO platform_contact_proof_runtime;
GRANT EXECUTE ON FUNCTION control.issue_initial_contact_challenge(uuid,text,text,text,timestamptz,boolean,bytea),
 control.ack_initial_contact_delivery(uuid,text,text,text,timestamptz,boolean,bytea),
 control.confirm_initial_contact_challenge(uuid,text,text,text,timestamptz,boolean,bytea) TO platform_contact_proof_runtime;
COMMIT;""")
                result = sql("""BEGIN;
INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(:'other_account',:'other_org',true);
INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(:'other_account',:'other_org',true);
INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(:'issuer',:'other_subject',:'other_account',true);
SELECT control.issue_customer_session(:'issuer',:'subject',:'peer_sid',:'org',to_timestamp(:'peer_auth'::double precision)) IS NOT NULL;
SELECT control.issue_customer_session(:'issuer',:'other_subject',:'other_sid',:'other_org',to_timestamp(:'other_auth'::double precision)) IS NOT NULL;
INSERT INTO control.platform_administrator_grants(issuer,subject,is_active) VALUES(:'actor_issuer',:'actor_subject',true);
INSERT INTO control.initial_contact_approver_grants(grant_id,scope_id)
 SELECT id,:'org' FROM control.platform_administrator_grants WHERE issuer=:'actor_issuer' AND subject=:'actor_subject';
COMMIT;""", '-v', 'actor_issuer=' + actor_issuer, '-v', 'actor_subject=' + actor['sub'],
                    '-v', 'other_account=' + other_account, '-v', 'other_subject=' + other['sub'],
                    '-v', 'peer_sid=' + peer['sid'], '-v', 'peer_auth=' + str(peer['auth_time']),
                    '-v', 'other_sid=' + other['sid'], '-v', 'other_auth=' + str(other['auth_time']),
                    '-v', 'candidate=' + candidate, '-v', 'other_candidate=' + other_candidate, '-v', 'email=' + email)
                if result != 't\nt':
                    raise RuntimeError('Contact proof fixture setup failed')
                config['PROBE_CONTACT_CONNECTION'] = (
                    f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_contact_proof_runtime;Password={proof_password};SSL Mode=Disable')
                config['PROBE_CONTACT_CANDIDATE'] = candidate
                config['PROBE_CONTACT_OTHER_CANDIDATE'] = other_candidate
                config['PROBE_CONTACT_OTHER_SUBJECT'] = other['sub']
                config['PROBE_APPROVAL_SUBJECT'] = subject
                config['PROBE_ADMIN_SESSION_CONNECTION'] = (
                    f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_admin_session_runtime;Password={admin_session_password};SSL Mode=Disable')
                config['PROBE_CONTACT_APPROVAL_CONNECTION'] = (
                    f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_contact_approval_runtime;Password={approval_password};SSL Mode=Disable')
                def grant_other():
                    sql("""INSERT INTO control.initial_contact_approver_grants(grant_id,scope_id)
 SELECT id,:'other_org' FROM control.platform_administrator_grants WHERE issuer=:'actor_issuer' AND subject=:'actor_subject';""",
                        '-v', 'actor_issuer=' + actor_issuer, '-v', 'actor_subject=' + actor['sub'])
                def approval_state():
                    return sql("""SELECT
 (SELECT count(*) FROM control.initial_security_contact_candidates WHERE approved_by_session_id IS NOT NULL),
 (SELECT count(*) FROM control.platform_administrator_sessions WHERE revoked_at IS NULL),
 (SELECT count(*) FROM control.identity_security_contacts);""")
                def state():
                    return sql("""SELECT
 (SELECT count(*) FROM control.initial_security_contact_challenges),
 (SELECT count(*) FROM control.initial_security_contact_challenges WHERE delivered_at IS NOT NULL),
 (SELECT count(*) FROM control.initial_security_contact_challenges WHERE confirmed_at IS NOT NULL),
 (SELECT count(*) FROM control.identity_security_contacts);""")
                yield config, state, grant_other, approval_state
                if state() != '2|1|1|1':
                    raise RuntimeError('Contact proof final evidence mismatch')
                exact = sql("""SELECT
 (SELECT count(*) FROM control.identity_security_contacts c WHERE c.issuer=:'issuer' AND c.subject=:'subject'
 AND c.email=:'email' AND c.verification_evidence=:'candidate'),
 (SELECT count(*) FROM control.initial_security_contact_challenges q WHERE q.candidate_id=:'candidate'
 AND q.session_id=:'session' AND q.confirmed_at IS NOT NULL AND octet_length(q.digest)=32),
 (SELECT count(*) FROM control.initial_security_contact_challenges q WHERE q.candidate_id=:'other_candidate'
 AND q.delivered_at IS NULL AND q.confirmed_at IS NULL),
 (SELECT count(*) FROM control.customer_sessions WHERE revoked_at IS NULL),
 (SELECT count(*) FROM control.initial_security_contact_candidates c
 JOIN control.platform_administrator_sessions s ON s.id=c.approved_by_session_id
 JOIN control.platform_administrator_grants g ON g.id=s.grant_id
 WHERE g.issuer=:'actor_issuer' AND g.subject=:'actor_subject' AND s.revoked_at IS NULL AND c.email=:'email');""",
                    '-v', 'candidate=' + candidate, '-v', 'other_candidate=' + other_candidate, '-v', 'email=' + email,
                    '-v', 'actor_issuer=' + actor_issuer, '-v', 'actor_subject=' + actor['sub'])
                if exact != '1|1|1|3|2':
                    raise RuntimeError('Contact proof exact account, session or failed-delivery isolation mismatch')
                print('PASS: actual contact proof binds only preapproved exact subject; failed SMTP remains unconfirmed and independent sessions preserved', flush=True)
                return
            if security_event is not None:
                email, peer_token, other_token = security_event
                seed()
                def claims_for(value):
                    part = value.split('.')[1]
                    c = json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
                    if c.get('iss') != issuer or not isinstance(c.get('sid'), str) or type(c.get('auth_time')) is not int:
                        raise RuntimeError('Unexpected security event fixture identity')
                    return c
                peer, other = claims_for(peer_token), claims_for(other_token)
                if peer.get('sub') != subject or peer['sid'] == sid or other.get('sub') == subject:
                    raise RuntimeError('Security event fixture requires independent sessions and subjects')
                other_account = str(uuid.uuid4())
                reader_password, notice_password = secrets.token_hex(32), secrets.token_hex(32)
                gap_password = secrets.token_hex(32)
                gap_evidence = str(uuid.uuid4())
                run('exec', '-T', 'postgres', 'sh', '-ec',
                    'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
                    input_text=f"""BEGIN;
CREATE ROLE platform_security_event_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{reader_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_security_event_runtime;
GRANT USAGE ON SCHEMA control TO platform_security_event_runtime;
GRANT EXECUTE ON FUNCTION control.receive_provider_security_event(text,text,text,text,timestamptz) TO platform_security_event_runtime;
CREATE ROLE platform_security_gap_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{gap_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_security_gap_runtime;
GRANT USAGE ON SCHEMA control TO platform_security_gap_runtime;
GRANT EXECUTE ON FUNCTION control.quarantine_provider_event_gap(text,uuid,text) TO platform_security_gap_runtime;
CREATE ROLE platform_notification_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{notice_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_notification_runtime;
GRANT USAGE ON SCHEMA control TO platform_notification_runtime;
GRANT EXECUTE ON FUNCTION control.claim_identity_security_notification(),control.ack_identity_security_notification(uuid,uuid) TO platform_notification_runtime;
COMMIT;""")
                result = sql("""BEGIN;
INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(:'other_account',:'other_org',true);
INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(:'other_account',:'other_org',true);
INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(:'issuer',:'other_subject',:'other_account',true);
SELECT control.issue_customer_session(:'issuer',:'subject',:'peer_sid',:'org',to_timestamp(:'peer_auth'::double precision)) IS NOT NULL;
SELECT control.issue_customer_session(:'issuer',:'other_subject',:'other_sid',:'other_org',to_timestamp(:'other_auth'::double precision)) IS NOT NULL;
SELECT control.record_initial_verified_security_contact(:'issuer',:'subject',:'email',gen_random_uuid());
COMMIT;""", '-v', 'other_account=' + other_account, '-v', 'other_subject=' + other['sub'],
                    '-v', 'peer_sid=' + peer['sid'], '-v', 'peer_auth=' + str(peer['auth_time']),
                    '-v', 'other_sid=' + other['sid'], '-v', 'other_auth=' + str(other['auth_time']), '-v', 'email=' + email)
                if result != 't\nt\nt':
                    raise RuntimeError('Security event fixture setup failed')
                def bind_event_connections(p):
                    config['PROBE_SECURITY_EVENT_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_security_event_runtime;Password={reader_password};SSL Mode=Disable')
                    config['PROBE_SECURITY_GAP_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_security_gap_runtime;Password={gap_password};SSL Mode=Disable')
                    config['PROBE_NOTIFICATION_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_notification_runtime;Password={notice_password};SSL Mode=Disable')
                    config['PROBE_CONTROL_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_runtime;Password={passwords["PLATFORM_RUNTIME_PASSWORD"]};SSL Mode=Disable')
                bind_event_connections(port)
                config['PROBE_SECURITY_GAP_EVIDENCE'] = gap_evidence
                def state():
                    return sql("""SELECT
 (SELECT count(*) FROM control.provider_security_event_receipts),
 (SELECT count(*) FROM control.identity_security_audit),
 (SELECT count(*) FROM control.identity_security_notifications),
 (SELECT count(*) FROM control.identity_security_notifications WHERE delivered_at IS NOT NULL),
 (SELECT count(*) FROM control.customer_sessions WHERE account_id=:'account' AND revoked_at IS NOT NULL),
 (SELECT count(*) FROM control.customer_sessions WHERE account_id=:'other_account' AND revoked_at IS NULL);""", '-v', 'other_account=' + other_account)
                def receipt():
                    return json.loads(sql("""SELECT coalesce(json_agg(json_build_object(
 'event',r.event_id,'subject',r.subject,'kind',r.kind,'occurred_ms',floor(extract(epoch FROM r.provider_occurred_at)*1000)::bigint,
 'cutoff',i.credential_reauthenticate_after,'audit',r.audit_id,'recipient',n.email) ORDER BY r.event_id),'[]'::json)
 FROM control.provider_security_event_receipts r JOIN control.identity_security_audit e ON e.id=r.audit_id
 JOIN control.identity_security_notifications n ON n.audit_id=e.id
 JOIN control.identity_accounts i ON i.id=:'account'
 WHERE r.issuer=:'issuer' AND r.subject=:'subject' AND e.subject=r.subject AND e.kind=r.kind;"""))
                def restart_events():
                    # Published ephemeral host ports may change when the
                    # disposable container restarts. In-container psql
                    # readback does not validate the old external endpoint.
                    # Reuse the existing reservation fixture restart pattern.
                    run('stop', 'postgres')
                    run('up', '-d', '--wait', 'postgres', timeout=300)
                    new_host, new_port = run('port', 'postgres', '5432').rsplit(':', 1)
                    if new_host != '127.0.0.1' or not new_port.isdecimal():
                        raise RuntimeError('Unexpected recovered security event database binding')
                    bind_event_connections(new_port)
                    print('PASS: security event fixture database restarted and dedicated connection endpoints refreshed', flush=True)
                yield config, state, receipt, restart_events
                if state() != '3|3|3|3|2|0':
                    raise RuntimeError('Provider security event final state mismatch')
                if sql("""SELECT count(*) FROM control.provider_event_gap_quarantines
 WHERE issuer=:'issuer' AND evidence_id=:'gap' AND reason='history_lost';""", '-v', 'gap=' + gap_evidence) != '1':
                    raise RuntimeError('Durable incident quarantine evidence missing')
                if sql("""SELECT control.issue_customer_session(:'issuer',:'subject','fresh-after-gap',:'org',date_trunc('second',clock_timestamp())) IS NULL;""") != 't':
                    raise RuntimeError('Issuer quarantine permitted fresh session')
                print('PASS: explicit incident command durably quarantined exact issuer; fresh issuance denied despite successful scans', flush=True)
                if sql("""SELECT control.issue_customer_session(:'issuer',:'subject','old-auth-replay',:'org',to_timestamp(:'auth'::double precision)) IS NULL;""") != 't':
                    raise RuntimeError('Old authentication accepted after provider security event')
                print('PASS: actual provider password event revoked two local sessions, preserved other account until separate issuer incident, and blocked old authentication', flush=True)
                return
            if notification_test:
                seed()
                notification_password = secrets.token_hex(32)
                run('exec', '-T', 'postgres', 'sh', '-ec',
                    'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
                    input_text=f"""BEGIN;
CREATE ROLE platform_notification_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{notification_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_notification_runtime;
GRANT USAGE ON SCHEMA control TO platform_notification_runtime;
GRANT EXECUTE ON FUNCTION control.claim_identity_security_notification(),control.ack_identity_security_notification(uuid,uuid) TO platform_notification_runtime;
COMMIT;""")
                config['PROBE_NOTIFICATION_CONNECTION'] = (
                    f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_notification_runtime;Password={notification_password};SSL Mode=Disable')
                # Preverified address and security event are trusted fixture evidence.
                # This does not claim actual provider event ingestion or contact verification.
                if sql("""SELECT control.record_initial_verified_security_contact(:'issuer',:'subject','recipient@example.invalid',gen_random_uuid());
SELECT control.apply_verified_identity_security_event(:'issuer',:'subject','fixture-password-change','password_changed');""") != 't\nt':
                    raise RuntimeError('Security notification setup failed')
                def state():
                    return sql("""SELECT count(*),coalesce(sum(attempts),0),count(delivered_at),count(lease_id)
 FROM control.identity_security_notifications;""")
                def expire_lease():
                    # Advance only the disposable lease timestamp instead of waiting two minutes.
                    sql("UPDATE control.identity_security_notifications SET lease_until=clock_timestamp()-interval '1 second' WHERE delivered_at IS NULL AND lease_id IS NOT NULL;")
                yield config, state, expire_lease
                if state() != '1|2|1|0':
                    raise RuntimeError('Notification final audit state mismatch')
                print('PASS: actual SMTP refusal preserved retry obligation; acceptance committed exact notification lease acknowledgement', flush=True)
                return
            if owner_mfa:
                seed()
                owner_password = secrets.token_hex(32)
                run('exec', '-T', 'postgres', 'sh', '-ec',
                    'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
                    input_text=f"""BEGIN;
CREATE ROLE platform_owner_session_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{owner_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_owner_session_runtime;
GRANT USAGE ON SCHEMA control TO platform_owner_session_runtime;
GRANT EXECUTE ON FUNCTION control.issue_owner_customer_session(text,text,text,uuid,timestamptz) TO platform_owner_session_runtime;
COMMIT;""")
                config['PROBE_OWNER_CONNECTION'] = (
                    f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_owner_session_runtime;Password={owner_password};SSL Mode=Disable')
                def designate():
                    sql("UPDATE control.identity_accounts SET owner_mfa_required_since=clock_timestamp() WHERE id=:'account';")
                    if sql("""SELECT
 (SELECT count(*) FROM control.customer_sessions WHERE id=:'session' AND revoked_at IS NOT NULL AND NOT owner_mfa_verified),
 (SELECT count(*) FROM control.session_lifecycle_audit WHERE session_id=:'session' AND event_type='revoked');""") != '1|1':
                        raise RuntimeError('Owner designation failed to revoke original session')
                def assert_no_owner_session():
                    if sql("SELECT count(*) FROM control.customer_sessions WHERE owner_mfa_verified;") != '0':
                        raise RuntimeError('Owner session created without fresh MFA')
                def revoke_owner():
                    result = sql("SELECT control.revoke_customer_session(:'issuer',:'subject',b.provider_session_id) FROM control.customer_session_bindings b JOIN control.customer_sessions s ON s.id=b.session_id WHERE s.owner_mfa_verified AND s.account_id=:'account';")
                    if result != 't':
                        raise RuntimeError('Fixture owner local revocation failed')
                yield config, designate, assert_no_owner_session, revoke_owner
                counts = sql("""SELECT
 (SELECT count(*) FROM control.customer_sessions),
 (SELECT count(*) FROM control.customer_sessions WHERE revoked_at IS NOT NULL),
 (SELECT count(*) FROM control.customer_sessions s JOIN control.identity_accounts a ON a.id=s.account_id
   WHERE s.owner_mfa_verified AND s.authenticated_at>a.owner_mfa_required_since
   AND s.expires_at=s.authenticated_at+interval '12 hours'),
 (SELECT count(*) FROM control.session_lifecycle_audit WHERE event_type='issued'),
 (SELECT count(*) FROM control.session_lifecycle_audit WHERE event_type='revoked'),
 (SELECT count(*) FROM control.platform_administrator_sessions);""")
                if counts != '2|2|1|1|2|0':
                    raise RuntimeError('Owner MFA exact persisted session evidence mismatch')
                print('PASS: actual owner MFA session preserved original deadline and exact revocation audit without administrator session', flush=True)
                return
            if admin_grant is not None:
                admin_issuer, admin_subject = admin_grant
                admin_writer_password = secrets.token_hex(32)
                run('exec', '-T', 'postgres', 'sh', '-ec',
                    'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
                    input_text=f"""BEGIN;
CREATE ROLE platform_admin_session_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{admin_writer_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_admin_session_runtime;
GRANT USAGE ON SCHEMA control TO platform_admin_session_runtime;
GRANT EXECUTE ON FUNCTION control.issue_platform_administrator_session(text,text,text,timestamptz),
 control.resolve_platform_administrator_session(text,text,text,timestamptz),
 control.revoke_platform_administrator_session(text,text,text,timestamptz) TO platform_admin_session_runtime;
COMMIT;""")
                config['PROBE_ADMIN_SESSION_CONNECTION'] = (
                    f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_admin_session_runtime;Password={admin_writer_password};SSL Mode=Disable')
                sql("INSERT INTO control.platform_administrator_grants(issuer,subject,is_active) VALUES(:'admin_issuer',:'admin_subject',true);",
                    '-v', 'admin_issuer=' + admin_issuer, '-v', 'admin_subject=' + admin_subject)
                if admin_management:
                    management_password = secrets.token_hex(32)
                    run('exec', '-T', 'postgres', 'sh', '-ec',
                        'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
                        input_text=f"""BEGIN;
CREATE ROLE platform_admin_management_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{management_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_admin_management_runtime;
GRANT USAGE ON SCHEMA control TO platform_admin_management_runtime;
GRANT EXECUTE ON FUNCTION control.list_own_platform_administrator_sessions(text,text,text,timestamptz),
 control.revoke_own_platform_administrator_session(text,text,text,timestamptz,uuid) TO platform_admin_management_runtime;
COMMIT;""")
                    config['PROBE_ADMIN_MANAGEMENT_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_admin_management_runtime;Password={management_password};SSL Mode=Disable')
                    reconciliation_password = secrets.token_hex(32)
                    logout_password = secrets.token_hex(32)
                    run('exec', '-T', 'postgres', 'sh', '-ec',
                        'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
                        input_text=f"""BEGIN;
CREATE ROLE platform_admin_reconciliation_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{reconciliation_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_admin_reconciliation_runtime;
GRANT USAGE ON SCHEMA control TO platform_admin_reconciliation_runtime;
GRANT EXECUTE ON FUNCTION control.claim_administrator_revocation(text),control.observe_administrator_provider_absence(uuid,uuid,text,text,text) TO platform_admin_reconciliation_runtime;
CREATE ROLE platform_admin_logout_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{logout_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_admin_logout_runtime;
GRANT USAGE ON SCHEMA control TO platform_admin_logout_runtime;
GRANT EXECUTE ON FUNCTION control.apply_platform_administrator_logout(text,text,text,text) TO platform_admin_logout_runtime;
COMMIT;""")
                    config['PROBE_LOGOUT_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_admin_logout_runtime;Password={logout_password};SSL Mode=Disable')
                    config['PROBE_ADMIN_RECONCILIATION_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_admin_reconciliation_runtime;Password={reconciliation_password};SSL Mode=Disable')
                    def pending_target():
                        # Disposable maintenance fixture only; a deployed worker
                        # must have its own narrowly scoped provider capability.
                        target = sql("SELECT session_id FROM control.platform_administrator_revocation_reconciliation WHERE observed_at IS NULL;")
                        if not target:
                            raise RuntimeError('No pending administrator revocation')
                        return sql("SELECT * FROM control.resolve_pending_administrator_revocation(:'target'::uuid);",
                                   '-v', 'target=' + str(uuid.UUID(target))).split('|')
                    yield config, pending_target
                    counts = sql("""SELECT
 (SELECT count(*) FROM control.platform_administrator_sessions),
 (SELECT count(*) FROM control.platform_administrator_sessions WHERE revoked_at IS NOT NULL),
 (SELECT count(*) FROM control.platform_administrator_session_audit WHERE event_type='issued'),
 (SELECT count(*) FROM control.platform_administrator_session_audit WHERE event_type='revoked'),
 (SELECT count(*) FROM control.platform_administrator_session_management_audit m
   JOIN control.platform_administrator_sessions a ON a.id=m.actor_session_id
   JOIN control.platform_administrator_sessions t ON t.id=m.target_session_id
   WHERE a.grant_id=t.grant_id AND a.id<>t.id AND a.revoked_at IS NULL
   AND t.revoked_at=m.occurred_at AND a.expires_at=a.authenticated_at+interval '12 hours'
   AND t.expires_at=t.authenticated_at+interval '12 hours'),
 (SELECT count(*) FROM control.platform_administrator_session_management_audit),
 (SELECT count(*) FROM control.platform_administrator_revocation_reconciliation q
  JOIN control.platform_administrator_session_management_audit m ON m.target_session_id=q.session_id
  JOIN control.platform_administrator_sessions s ON s.id=q.session_id
  JOIN control.platform_administrator_grants g ON g.id=s.grant_id
  JOIN control.platform_administrator_logout_receipts r ON r.issuer=g.issuer AND r.subject=g.subject
   AND r.provider_session_id=s.provider_session_id AND r.event_id=q.observation_event_id
  WHERE q.observed_at IS NOT NULL AND q.queued_at=m.occurred_at
  AND q.provider_absence_observed_at IS NOT NULL AND q.attempts=1 AND q.lease_id IS NULL),
 (SELECT count(*) FROM control.platform_administrator_revocation_reconciliation),
 (SELECT count(*) FROM control.customer_sessions);""")
                    if counts != '2|1|2|1|1|1|1|1|0':
                        raise RuntimeError('Administrative multi-device management audit mismatch')
                    print('PASS: actual two administrator sessions and exact distinct actor-target audit persisted without customer effects', flush=True)
                    print('PASS: actual targeted provider logout reconciled exact local obligation with signed receipt', flush=True)
                    return
                if admin_logout:
                    logout_password = secrets.token_hex(32)
                    run('exec', '-T', 'postgres', 'sh', '-ec',
                        'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
                        input_text=f"""BEGIN;
CREATE ROLE platform_admin_logout_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{logout_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_admin_logout_runtime;
GRANT USAGE ON SCHEMA control TO platform_admin_logout_runtime;
GRANT EXECUTE ON FUNCTION control.apply_platform_administrator_logout(text,text,text,text) TO platform_admin_logout_runtime;
COMMIT;""")
                    def set_connections(p):
                        config['PROBE_ADMIN_SESSION_CONNECTION'] = (
                            f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_admin_session_runtime;Password={admin_writer_password};SSL Mode=Disable')
                        config['PROBE_LOGOUT_CONNECTION'] = (
                            f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_admin_logout_runtime;Password={logout_password};SSL Mode=Disable')
                    set_connections(port)
                    def restart(available):
                        if not available:
                            run('stop', 'postgres')
                            return
                        run('up', '-d', '--wait', 'postgres', timeout=300)
                        host, new_port = run('port', 'postgres', '5432').rsplit(':', 1)
                        if host != '127.0.0.1' or not new_port.isdecimal():
                            raise RuntimeError('Unexpected recovered admin database binding')
                        set_connections(new_port)
                    def snapshot():
                        return sql("""SELECT
 (SELECT count(*) FROM control.platform_administrator_sessions),
 (SELECT count(*) FROM control.platform_administrator_sessions WHERE revoked_at IS NOT NULL),
 (SELECT count(*) FROM control.platform_administrator_session_audit WHERE event_type='issued'),
 (SELECT count(*) FROM control.platform_administrator_session_audit WHERE event_type='revoked'),
 (SELECT count(*) FROM control.platform_administrator_logout_receipts),
 (SELECT count(*) FROM control.platform_administrator_logout_barriers),
 (SELECT count(*) FROM control.customer_sessions),
 (SELECT count(*) FROM control.provider_logout_receipts);""")
                    def exact_evidence(event, target_sid):
                        return sql("""SELECT
 (SELECT count(*) FROM control.platform_administrator_logout_receipts
   WHERE issuer=:'admin_issuer' AND subject=:'admin_subject' AND event_id=:'event' AND provider_session_id=:'target_sid'),
 (SELECT count(*) FROM control.platform_administrator_logout_barriers
   WHERE issuer=:'admin_issuer' AND subject=:'admin_subject' AND provider_session_id=:'target_sid'),
 (SELECT count(*) FROM control.platform_administrator_sessions s
   JOIN control.platform_administrator_grants g ON g.id=s.grant_id
   JOIN control.platform_administrator_session_audit a ON a.session_id=s.id AND a.event_type='revoked'
   WHERE g.issuer=:'admin_issuer' AND g.subject=:'admin_subject' AND s.provider_session_id=:'target_sid'
   AND s.revoked_at=a.occurred_at AND s.expires_at=s.authenticated_at+interval '12 hours');""",
                            '-v', 'admin_issuer=' + admin_issuer, '-v', 'admin_subject=' + admin_subject,
                            '-v', 'event=' + event, '-v', 'target_sid=' + target_sid)
                    yield config, restart, snapshot, exact_evidence
                    if snapshot() != '1|1|1|1|1|1|0|0':
                        raise RuntimeError('Administrative callback final receipt/barrier/audit mismatch')
                    print('PASS: independent administrative callback durable receipt, barrier and revocation without customer effects', flush=True)
                    return
                if admin_reactivated:
                    sql("""BEGIN;
UPDATE control.platform_administrator_grants SET is_active=false WHERE issuer=:'admin_issuer' AND subject=:'admin_subject';
UPDATE control.platform_administrator_grants SET is_active=true WHERE issuer=:'admin_issuer' AND subject=:'admin_subject';
COMMIT;""", '-v', 'admin_issuer=' + admin_issuer, '-v', 'admin_subject=' + admin_subject)
                    def assert_old_denied():
                        counts = sql("""SELECT
 (SELECT count(*) FROM control.platform_administrator_grants WHERE is_active AND reauthenticate_after IS NOT NULL),
 (SELECT count(*) FROM control.platform_administrator_sessions),
 (SELECT count(*) FROM control.platform_administrator_session_audit),
 (SELECT count(*) FROM control.customer_sessions);""")
                        if counts != '1|0|0|0':
                            raise RuntimeError('Previously unseen administrative session was not blocked')
                        print('PASS: actual pre-reactivation provider identity left no local session or audit', flush=True)
                    yield config, assert_old_denied
                    counts = sql("""SELECT
 (SELECT count(*) FROM control.platform_administrator_grants WHERE is_active AND reauthenticate_after IS NOT NULL),
 (SELECT count(*) FROM control.platform_administrator_sessions s JOIN control.platform_administrator_grants g ON g.id=s.grant_id
  WHERE s.authenticated_at>g.reauthenticate_after AND s.expires_at=s.authenticated_at+interval '12 hours' AND s.revoked_at IS NOT NULL),
 (SELECT count(*) FROM control.platform_administrator_sessions),
 (SELECT count(*) FROM control.platform_administrator_session_audit WHERE event_type='issued'),
 (SELECT count(*) FROM control.platform_administrator_session_audit WHERE event_type='revoked'),
 (SELECT count(*) FROM control.customer_sessions);""")
                    if counts != '1|1|1|1|1|0':
                        raise RuntimeError('Fresh administrative login after reactivation evidence mismatch')
                    print('PASS: actual post-reactivation session alone persisted with original 12-hour deadline and exact audit', flush=True)
                    return
                yield config
                counts = sql("""SELECT
 (SELECT count(*) FROM control.platform_administrator_sessions WHERE revoked_at IS NOT NULL AND expires_at=authenticated_at+interval '12 hours'),
 (SELECT count(*) FROM control.platform_administrator_session_audit WHERE event_type='issued'),
 (SELECT count(*) FROM control.platform_administrator_session_audit WHERE event_type='revoked'),
 (SELECT count(*) FROM control.customer_sessions);""")
                if counts != '1|1|1|0':
                    raise RuntimeError('Administrative local session evidence mismatch')
                print('PASS: actual independent administrative session persisted, revoked and audited without customer session', flush=True)
                return
            if with_reservation_writer:
                seed()
                low_part = enrollment_low_actor_token.split('.')[1]
                low_claims = json.loads(base64.urlsafe_b64decode(low_part + '=' * (-len(low_part) % 4)))
                low_sid = low_claims.get('sid')
                if (low_claims.get('iss') != issuer or low_claims.get('sub') != subject
                        or not isinstance(low_sid, str) or not low_sid.strip() or len(low_sid) > 512 or low_sid == sid):
                    raise RuntimeError('Invalid coordinator low-assurance session')
                sql("INSERT INTO control.enrollment_approver_grants(account_id,organization_id) VALUES (:'account',:'org');")
                if sql("SELECT control.issue_customer_session(:'issuer',:'subject',:'low_sid',:'org',to_timestamp(:'low_auth'::double precision)) IS NOT NULL;",
                       '-v', 'low_sid=' + low_sid, '-v', 'low_auth=' + str(low_claims['auth_time'])) != 't':
                    raise RuntimeError('Coordinator low-assurance session failed')
                reservation_password = secrets.token_hex(32)
                credential_password = secrets.token_hex(32)
                activation_password = secrets.token_hex(32)
                management_password = secrets.token_hex(32)
                abandoned_password = secrets.token_hex(32)
                expired_password = secrets.token_hex(32)
                queued_suspension_password = secrets.token_hex(32)
                reconciliation_password = secrets.token_hex(32)
                run('exec', '-T', 'postgres', 'sh', '-ec',
                    'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
                    input_text=f"""BEGIN;
CREATE ROLE platform_reservation_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{reservation_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_reservation_runtime;
GRANT USAGE ON SCHEMA control TO platform_reservation_runtime;
GRANT EXECUTE ON FUNCTION control.reserve_provider_enrollment(uuid,uuid,text,text,text),
 control.bind_provider_enrollment(uuid,uuid,text,text,text,uuid,uuid),
 control.cancel_provider_enrollment(uuid,uuid,text,text,text),
 control.resolve_provider_staging_nonce(uuid,uuid,text,text,text),
 control.stage_reserved_provider_enrollment(uuid,uuid,text,text,text,uuid,uuid) TO platform_reservation_runtime;
CREATE ROLE platform_credential_setup_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{credential_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_credential_setup_runtime;
GRANT USAGE ON SCHEMA control TO platform_credential_setup_runtime;
GRANT EXECUTE ON FUNCTION control.resolve_credential_setup_nonce(uuid,uuid,text,text,text),
 control.issue_credential_setup_authorization(uuid,uuid,text,text,text,uuid,uuid,bytea),
 control.claim_credential_setup_authorization(uuid,uuid,text,text,text,uuid,uuid,bytea),
 control.begin_initial_credential_write(uuid,uuid,text,text,text,uuid,uuid,bytea),
 control.observe_initial_credential_write(uuid,uuid,text,text,text,uuid,uuid,bytea,uuid),
 control.resolve_recipient_handoff_nonce(uuid,uuid,text,text,text),
 control.issue_recipient_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid,bytea),
 control.confirm_recipient_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid,bytea) TO platform_credential_setup_runtime;
GRANT EXECUTE ON FUNCTION control.resolve_independent_handoff_nonce(uuid,uuid,text,text,text),
 control.attest_independent_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid),
 control.resolve_recipient_password_nonce(uuid,uuid,text,text,text),
 control.begin_recipient_password_setup(uuid,uuid,text,text,text,uuid,uuid,uuid),
 control.observe_recipient_password_setup(uuid,uuid,text,text,text,uuid,uuid,uuid),
 control.resolve_provider_enablement_nonce(uuid,uuid,text,text,text),
 control.begin_provider_enablement(uuid,uuid,text,text,text,uuid,uuid,uuid),
 control.observe_provider_enablement(uuid,uuid,text,text,text,uuid,uuid,uuid),
 control.resolve_verified_target_nonce(uuid,uuid,text,text,text,timestamptz),
 control.record_verified_target_login(uuid,uuid,text,text,text,timestamptz,uuid,uuid) TO platform_credential_setup_runtime;
CREATE ROLE platform_local_activation_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{activation_password}';
CREATE ROLE platform_account_management_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{management_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_local_activation_runtime,platform_account_management_runtime;
GRANT USAGE ON SCHEMA control TO platform_local_activation_runtime,platform_account_management_runtime;
GRANT EXECUTE ON FUNCTION control.resolve_verified_local_activation_nonce(uuid,uuid,text,text,text,text,text,timestamptz),
 control.activate_verified_provider_enrollment(uuid,uuid,text,text,text,text,text,timestamptz,uuid,uuid) TO platform_local_activation_runtime;
GRANT EXECUTE ON FUNCTION control.issue_ordinary_customer_session(uuid,text,text,text,timestamptz),
 control.list_own_customer_sessions(uuid,text,text,text,timestamptz),control.revoke_own_customer_session(uuid,text,text,text,timestamptz,uuid),
 control.list_managed_customer_sessions(uuid,text,text,text,timestamptz,uuid),control.revoke_managed_customer_session(uuid,text,text,text,timestamptz,uuid),
 control.suspend_ordinary_account(uuid,text,text,text,timestamptz,uuid) TO platform_account_management_runtime;
CREATE ROLE platform_abandoned_reservation_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{abandoned_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_abandoned_reservation_runtime;
GRANT USAGE ON SCHEMA control TO platform_abandoned_reservation_runtime;
GRANT EXECUTE ON FUNCTION control.claim_abandoned_reservation(text),control.observe_abandoned_reservation(uuid,uuid,text,uuid,uuid,text,uuid) TO platform_abandoned_reservation_runtime;
CREATE ROLE platform_expired_enablement_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{expired_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_expired_enablement_runtime;
GRANT USAGE ON SCHEMA control TO platform_expired_enablement_runtime;
GRANT EXECUTE ON FUNCTION control.claim_expired_enablement(text),
 control.observe_expired_enablement_disabled(uuid,uuid,text,uuid,uuid,uuid,uuid) TO platform_expired_enablement_runtime;
CREATE ROLE platform_queued_suspension_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{queued_suspension_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_queued_suspension_runtime;
GRANT USAGE ON SCHEMA control TO platform_queued_suspension_runtime;
GRANT EXECUTE ON FUNCTION control.claim_provider_suspension(text),
 control.observe_claimed_provider_suspension(uuid,uuid,text,uuid,uuid,uuid,uuid) TO platform_queued_suspension_runtime;
CREATE ROLE platform_suspension_reconciliation_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{reconciliation_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_suspension_reconciliation_runtime;
GRANT USAGE ON SCHEMA control TO platform_suspension_reconciliation_runtime;
GRANT EXECUTE ON FUNCTION control.resolve_pending_provider_suspension(uuid),
 control.observe_provider_suspension(uuid,uuid,uuid,uuid,uuid) TO platform_suspension_reconciliation_runtime;
COMMIT;""")
                privileges = sql("""SELECT
has_function_privilege('platform_reservation_runtime','control.reserve_provider_enrollment(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_reservation_runtime','control.bind_provider_enrollment(uuid,uuid,text,text,text,uuid,uuid)','EXECUTE'),
has_function_privilege('platform_reservation_runtime','control.cancel_provider_enrollment(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_reservation_runtime','control.resolve_provider_staging_nonce(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_reservation_runtime','control.stage_reserved_provider_enrollment(uuid,uuid,text,text,text,uuid,uuid)','EXECUTE'),
has_function_privilege('platform_reservation_runtime','control.stage_enrollment_inactive_core(uuid,uuid,text,text)','EXECUTE'),
has_function_privilege('platform_reservation_runtime','control.approve_customer_enrollment(uuid,uuid,text,text,text,text,text)','EXECUTE'),
has_function_privilege('platform_reservation_runtime','control.stage_customer_enrollment(uuid,uuid,text,text)','EXECUTE'),
has_function_privilege('platform_reservation_runtime','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_reservation_runtime','control.issue_customer_session(text,text,text,uuid,timestamptz)','EXECUTE'),
has_table_privilege('platform_reservation_runtime','control.provider_enrollment_reservations','SELECT'),
has_table_privilege('platform_reservation_runtime','control.approved_enrollments','INSERT');""")
                if privileges != 't|t|t|t|t|f|f|f|f|f|f|f':
                    raise RuntimeError('Coordinator privileges not isolated')
                credential_privileges = sql("""SELECT
has_function_privilege('platform_credential_setup_runtime','control.resolve_credential_setup_nonce(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.issue_credential_setup_authorization(uuid,uuid,text,text,text,uuid,uuid,bytea)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.claim_credential_setup_authorization(uuid,uuid,text,text,text,uuid,uuid,bytea)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.begin_initial_credential_write(uuid,uuid,text,text,text,uuid,uuid,bytea)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.observe_initial_credential_write(uuid,uuid,text,text,text,uuid,uuid,bytea,uuid)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.resolve_recipient_handoff_nonce(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.issue_recipient_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid,bytea)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.confirm_recipient_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid,bytea)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.resolve_independent_handoff_nonce(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.attest_independent_handoff(uuid,uuid,text,text,text,uuid,uuid,uuid)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.resolve_recipient_password_nonce(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.begin_recipient_password_setup(uuid,uuid,text,text,text,uuid,uuid,uuid)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.observe_recipient_password_setup(uuid,uuid,text,text,text,uuid,uuid,uuid)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.resolve_provider_enablement_nonce(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.begin_provider_enablement(uuid,uuid,text,text,text,uuid,uuid,uuid)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.observe_provider_enablement(uuid,uuid,text,text,text,uuid,uuid,uuid)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.resolve_verified_target_nonce(uuid,uuid,text,text,text,timestamptz)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.record_verified_target_login(uuid,uuid,text,text,text,timestamptz,uuid,uuid)','EXECUTE'),
has_table_privilege('platform_credential_setup_runtime','control.verified_target_logins','UPDATE'),
has_table_privilege('platform_credential_setup_runtime','control.provider_enablements','UPDATE'),
has_table_privilege('platform_credential_setup_runtime','control.recipient_password_setups','UPDATE'),
has_table_privilege('platform_credential_setup_runtime','control.enrollment_handoff_verifier_grants','INSERT'),
has_table_privilege('platform_credential_setup_runtime','control.independent_handoff_attestations','UPDATE'),
has_table_privilege('platform_credential_setup_runtime','control.recipient_handoff_challenges','SELECT'),
has_table_privilege('platform_credential_setup_runtime','control.recipient_handoff_challenges','UPDATE'),
has_table_privilege('platform_credential_setup_runtime','control.initial_credential_writes','UPDATE'),
has_function_privilege('platform_credential_setup_runtime','control.stage_reserved_provider_enrollment(uuid,uuid,text,text,text,uuid,uuid)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_credential_setup_runtime','control.issue_customer_session(text,text,text,uuid,timestamptz)','EXECUTE'),
has_table_privilege('platform_credential_setup_runtime','control.credential_setup_authorizations','SELECT'),
has_table_privilege('platform_credential_setup_runtime','control.credential_setup_authorizations','UPDATE'),
has_function_privilege('platform_reservation_runtime','control.issue_credential_setup_authorization(uuid,uuid,text,text,text,uuid,uuid,bytea)','EXECUTE');""")
                if credential_privileges != 't|t|t|t|t|t|t|t|t|t|t|t|t|t|t|t|t|t|f|f|f|f|f|f|f|f|f|f|f|f|f|f':
                    raise RuntimeError('Credential setup privileges not isolated')
                config['PROBE_RESERVATION_REQUEST'] = str(uuid.uuid4())
                config['PROBE_DENIED_REQUEST'] = str(uuid.uuid4())
                config['PROBE_CANCEL_MISSING_REQUEST'] = str(uuid.uuid4())
                config['PROBE_CANCEL_ORPHAN_REQUEST'] = str(uuid.uuid4())
                config['PROBE_STAGE_REQUEST'] = str(uuid.uuid4())
                def set_connection(p):
                    # Every connection must follow the actual Docker port after restart.
                    config['PROBE_CONTROL_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_runtime;Password={passwords["PLATFORM_RUNTIME_PASSWORD"]};SSL Mode=Disable')
                    config['PROBE_RESERVATION_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_reservation_runtime;Password={reservation_password};SSL Mode=Disable')
                    config['PROBE_CREDENTIAL_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_credential_setup_runtime;Password={credential_password};SSL Mode=Disable')
                    config['PROBE_LOCAL_ACTIVATION_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_local_activation_runtime;Password={activation_password};SSL Mode=Disable')
                    config['PROBE_ACCOUNT_MANAGEMENT_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_account_management_runtime;Password={management_password};SSL Mode=Disable')
                    config['PROBE_ABANDONED_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_abandoned_reservation_runtime;Password={abandoned_password};SSL Mode=Disable')
                    config['PROBE_EXPIRED_ENABLEMENT_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_expired_enablement_runtime;Password={expired_password};SSL Mode=Disable')
                    config['PROBE_QUEUED_SUSPENSION_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_queued_suspension_runtime;Password={queued_suspension_password};SSL Mode=Disable')
                    config['PROBE_SUSPENSION_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={p};Database=platform_control;Username=platform_suspension_reconciliation_runtime;Password={reconciliation_password};SSL Mode=Disable')
                set_connection(port)
                def restart():
                    run('stop', 'postgres')
                    run('up', '-d', '--wait', 'postgres', timeout=300)
                    new_host, new_port = run('port', 'postgres', '5432').rsplit(':', 1)
                    if new_host != '127.0.0.1' or not new_port.isdecimal():
                        raise RuntimeError('Unexpected recovered reservation database binding')
                    set_connection(new_port)
                def reservation_state(bound=False):
                    counts = sql("""SELECT
(SELECT count(*) FROM control.provider_enrollment_reservations),
(SELECT count(*) FROM control.approved_enrollments),
(SELECT count(*) FROM control.identity_accounts),
(SELECT count(*) FROM control.customer_sessions WHERE revoked_at IS NULL),
(SELECT count(*) FROM control.provider_enrollment_reservations WHERE request_id=:'request' AND organization_id=:'org'
 AND reserved_by=:'account' AND reserved_session_id=:'session' AND issuer=:'issuer'),
(SELECT count(*) FROM control.provider_enrollment_reservations r JOIN control.approved_enrollments a ON a.request_id=r.approval_request_id
 WHERE r.request_id=:'request' AND r.organization_id=:'org' AND r.bound_session_id=:'session'
 AND a.approved_session_id=:'session' AND a.target_issuer=r.issuer AND a.target_subject=r.provider_subject::text
 AND a.expires_at=r.expires_at AND a.staged_at IS NULL AND a.cancelled_at IS NULL);""",
                        '-v', 'request=' + config['PROBE_RESERVATION_REQUEST'])
                    if counts != ('1|1|1|2|1|1' if bound else '1|0|1|2|1|0'):
                        raise RuntimeError('Committed reservation state mismatch')
                    value = sql("""SELECT json_build_object('nonce',ownership_nonce,'reserved_at',reserved_at,
 'expires_at',expires_at,'subject',provider_subject,'bound_at',bound_at)
 FROM control.provider_enrollment_reservations WHERE request_id=:'request';""",
                        '-v', 'request=' + config['PROBE_RESERVATION_REQUEST'])
                    return json.loads(value)
                def cancellation_state(staged=False, witnessed=False):
                    counts = sql("""SELECT
(SELECT count(*) FROM control.provider_enrollment_reservations),
(SELECT count(*) FROM control.approved_enrollments),
(SELECT count(*) FROM control.identity_accounts),
(SELECT count(*) FROM control.customer_sessions WHERE revoked_at IS NULL),
(SELECT count(*) FROM control.provider_enrollment_reservations WHERE cancelled_at IS NOT NULL AND cancelled_by=:'account'
 AND cancelled_session_id=:'session' AND organization_id=:'org'),
(SELECT count(*) FROM control.provider_enrollment_reservations WHERE request_id IN (:'missing',:'orphan') AND provider_subject IS NULL AND approval_request_id IS NULL),
(SELECT count(*) FROM control.provider_enrollment_reservations r JOIN control.approved_enrollments a ON a.request_id=r.approval_request_id
 WHERE r.request_id=:'request' AND r.cancelled_at=a.cancelled_at AND r.cancelled_by=a.cancelled_by
 AND r.cancelled_session_id=a.cancelled_session_id AND a.staged_at IS NULL);""",
                        '-v', 'request=' + config['PROBE_RESERVATION_REQUEST'],
                        '-v', 'missing=' + config['PROBE_CANCEL_MISSING_REQUEST'],
                        '-v', 'orphan=' + config['PROBE_CANCEL_ORPHAN_REQUEST'])
                    if counts != ('4|2|3|4|3|2|1' if witnessed else '4|2|2|2|3|2|1' if staged else '3|1|1|2|3|2|1'):
                        raise RuntimeError('Committed cancellation state mismatch')
                    value = sql("""SELECT json_agg(json_build_object('request',request_id,'nonce',ownership_nonce,
 'subject',provider_subject,'cancelled_at',cancelled_at,'cancelled_by',cancelled_by,'cancelled_session_id',cancelled_session_id)
 ORDER BY request_id) FROM control.provider_enrollment_reservations WHERE cancelled_at IS NOT NULL;""")
                    return json.loads(value)
                def staging_state():
                    value = sql("""SELECT json_build_object('request',r.request_id,'nonce',r.ownership_nonce,
 'subject',r.provider_subject,'staged_at',r.staged_at,'staged_by',r.staged_by,
 'staged_session_id',r.staged_session_id,'account',a.account_id)
 FROM control.provider_enrollment_reservations r
 JOIN control.approved_enrollments a ON a.request_id=r.approval_request_id
 JOIN control.identity_accounts i ON i.id=a.account_id
 JOIN control.organization_memberships m ON m.account_id=i.id AND m.organization_id=r.organization_id
 JOIN control.external_identities e ON e.account_id=i.id AND e.issuer=r.issuer AND e.subject=r.provider_subject::text
 WHERE r.request_id=:'stage_request' AND r.organization_id=:'org' AND r.staged_at=a.staged_at
 AND r.staged_by=:'account' AND r.staged_session_id=:'session' AND r.cancelled_at IS NULL
 AND a.activated_at IS NULL AND a.cancelled_at IS NULL AND NOT i.is_active AND NOT m.is_active AND NOT e.is_active
 AND NOT EXISTS(SELECT 1 FROM control.customer_sessions s WHERE s.account_id=i.id)
 AND NOT EXISTS(SELECT 1 FROM control.account_state_audit h WHERE h.account_id=i.id);""",
                        '-v', 'stage_request=' + config['PROBE_STAGE_REQUEST'])
                    if not value:
                        raise RuntimeError('Committed provider staging evidence missing')
                    return json.loads(value)
                def credential_state():
                    value = sql("""SELECT json_build_object('request',t.request_id,'issued_at',t.issued_at,'expires_at',t.expires_at,
 'issued_session_id',t.issued_session_id,'claimed_at',t.claimed_at,'claimed_session_id',t.claimed_session_id)
 FROM control.credential_setup_authorizations t JOIN control.provider_enrollment_reservations r ON r.request_id=t.request_id
 WHERE t.request_id=:'stage_request' AND t.issued_session_id=:'session' AND t.claimed_session_id=:'session'
 AND t.expires_at<=r.expires_at AND t.claimed_at IS NOT NULL AND octet_length(t.token_digest)=32
 AND (SELECT count(*) FROM control.credential_setup_authorizations)=1;""",
                        '-v', 'stage_request=' + config['PROBE_STAGE_REQUEST'])
                    if not value:
                        raise RuntimeError('Committed credential authorization evidence missing')
                    return json.loads(value)
                def initial_write_state():
                    value = sql("""SELECT json_build_object('request',w.request_id,'started_at',w.started_at,
 'started_session_id',w.started_session_id,'observed_at',w.observed_at,'observed_session_id',w.observed_session_id,
 'credential_id',w.provider_credential_id)
 FROM control.initial_credential_writes w JOIN control.credential_setup_authorizations t ON t.request_id=w.request_id
 WHERE w.request_id=:'stage_request' AND w.started_session_id=:'session' AND w.observed_session_id=:'session'
 AND w.started_at>=t.claimed_at AND w.observed_at<t.expires_at AND w.provider_credential_id IS NOT NULL
 AND (SELECT count(*) FROM control.initial_credential_writes)=1;""",
                        '-v', 'stage_request=' + config['PROBE_STAGE_REQUEST'])
                    if not value:
                        raise RuntimeError('Committed initial credential observation missing')
                    return json.loads(value)
                def handoff_state():
                    value = sql("""SELECT json_build_object('request',h.request_id,'issued_at',h.issued_at,'expires_at',h.expires_at,
 'issued_session_id',h.issued_session_id,'confirmed_at',h.confirmed_at,'confirmed_session_id',h.confirmed_session_id)
 FROM control.recipient_handoff_challenges h JOIN control.initial_credential_writes w ON w.request_id=h.request_id
 JOIN control.provider_enrollment_reservations r ON r.request_id=h.request_id
 WHERE h.request_id=:'stage_request' AND h.issued_session_id=:'session' AND h.confirmed_session_id=:'session'
 AND h.issued_at>=w.observed_at AND h.expires_at<=r.expires_at AND h.confirmed_at IS NOT NULL
 AND octet_length(h.challenge_digest)=32 AND (SELECT count(*) FROM control.recipient_handoff_challenges)=1;""",
                        '-v', 'stage_request=' + config['PROBE_STAGE_REQUEST'])
                    if not value:
                        raise RuntimeError('Committed recipient handoff evidence missing')
                    return json.loads(value)
                witness_account = str(uuid.uuid4())
                def seed_witness(high_token, low_token):
                    def claims_for(raw):
                        payload = raw.split('.')[1]
                        return json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
                    high, low = claims_for(high_token), claims_for(low_token)
                    witness_subject = high.get('sub')
                    if (not witness_subject or witness_subject == subject or low.get('sub') != witness_subject
                            or high.get('iss') != issuer or low.get('iss') != issuer
                            or not high.get('sid') or not low.get('sid') or high['sid'] == low['sid']
                            or high.get('acr') != 'enrollment-mfa' or low.get('acr') == 'enrollment-mfa'):
                        raise RuntimeError('Invalid independent witness fixture sessions')
                    sql("""BEGIN;
INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(:'witness',:'org',true);
INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(:'witness',:'org',true);
INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(:'issuer',:'witness_subject',:'witness',true);
INSERT INTO control.enrollment_approver_grants(account_id,organization_id) VALUES(:'witness',:'org');
INSERT INTO control.enrollment_handoff_verifier_grants(account_id,organization_id) VALUES(:'witness',:'org'),(:'account',:'org');
SELECT control.issue_customer_session(:'issuer',:'witness_subject',:'witness_sid',:'org',to_timestamp(:'witness_auth'::double precision));
SELECT control.issue_customer_session(:'issuer',:'witness_subject',:'witness_low_sid',:'org',to_timestamp(:'witness_low_auth'::double precision));
COMMIT;""", '-v', 'witness=' + witness_account, '-v', 'witness_subject=' + witness_subject,
                        '-v', 'witness_sid=' + high['sid'], '-v', 'witness_low_sid=' + low['sid'],
                        '-v', 'witness_auth=' + str(high['auth_time']), '-v', 'witness_low_auth=' + str(low['auth_time']))
                    config['PROBE_WITNESS_TOKEN'] = high_token
                    config['PROBE_WITNESS_LOW_TOKEN'] = low_token
                def witness_state():
                    value = sql("""SELECT json_build_object('request',a.request_id,'verifier',a.verifier_account_id,
 'session',a.verifier_session_id,'credential',a.credential_id,'attested_at',a.attested_at)
 FROM control.independent_handoff_attestations a
 JOIN control.recipient_handoff_challenges h ON h.request_id=a.request_id
 JOIN control.initial_credential_writes w ON w.request_id=a.request_id
 JOIN control.customer_sessions s ON s.id=a.verifier_session_id AND s.account_id=a.verifier_account_id
 WHERE a.request_id=:'stage_request' AND a.organization_id=:'org' AND a.verifier_account_id=:'witness'
 AND a.verifier_account_id<>:'account' AND a.attested_at>=h.confirmed_at AND a.attested_at<h.expires_at
 AND a.credential_id=w.provider_credential_id AND (SELECT count(*) FROM control.independent_handoff_attestations)=1;""",
                        '-v', 'stage_request=' + config['PROBE_STAGE_REQUEST'], '-v', 'witness=' + witness_account)
                    if not value:
                        raise RuntimeError('Independent witness evidence missing')
                    return json.loads(value)
                def recipient_password_state():
                    value = sql("""SELECT json_build_object('request',p.request_id,'started_at',p.started_at,
 'started_session_id',p.started_session_id,'observed_at',p.observed_at,'credential_id',p.provider_credential_id)
 FROM control.recipient_password_setups p JOIN control.independent_handoff_attestations a ON a.request_id=p.request_id
 JOIN control.recipient_handoff_challenges h ON h.request_id=p.request_id
 WHERE p.request_id=:'stage_request' AND p.started_session_id=a.verifier_session_id
 AND p.started_at>=a.attested_at AND p.observed_at<h.expires_at AND p.provider_credential_id IS NOT NULL
 AND (SELECT count(*) FROM control.recipient_password_setups)=1;""",
                        '-v', 'stage_request=' + config['PROBE_STAGE_REQUEST'])
                    if not value:
                        raise RuntimeError('Recipient password observation missing')
                    return json.loads(value)
                def grant_enablement():
                    sql("INSERT INTO control.enrollment_activator_grants(account_id,organization_id) VALUES(:'witness',:'org');",
                        '-v', 'witness=' + witness_account)
                def enablement_state():
                    value = sql("""SELECT json_build_object('request',e.request_id,'started_at',e.started_at,
 'started_session_id',e.started_session_id,'observed_at',e.observed_at)
 FROM control.provider_enablements e JOIN control.recipient_password_setups p ON p.request_id=e.request_id
 JOIN control.recipient_handoff_challenges h ON h.request_id=e.request_id
 WHERE e.request_id=:'stage_request' AND e.started_session_id=p.started_session_id
 AND e.started_at>=p.observed_at AND e.observed_at<h.expires_at
 AND (SELECT count(*) FROM control.provider_enablements)=1;""",
                        '-v', 'stage_request=' + config['PROBE_STAGE_REQUEST'])
                    if not value:
                        raise RuntimeError('Provider enablement observation missing')
                    return json.loads(value)
                def target_login_state():
                    value = sql("""SELECT json_build_object('request',t.request_id,'sid',t.provider_session_id,
 'authenticated_at',extract(epoch FROM t.authenticated_at)::bigint,'observed_at',t.observed_at,'credential_id',t.credential_id)
 FROM control.verified_target_logins t JOIN control.provider_enablements e ON e.request_id=t.request_id
 JOIN control.recipient_password_setups p ON p.request_id=t.request_id
 WHERE t.request_id=:'stage_request' AND t.credential_id=p.provider_credential_id
 AND t.authenticated_at>=date_trunc('second',e.observed_at) AND t.observed_at>=e.observed_at
 AND (SELECT count(*) FROM control.verified_target_logins)=1;""",
                        '-v', 'stage_request=' + config['PROBE_STAGE_REQUEST'])
                    if not value:
                        raise RuntimeError('Verified target login evidence missing')
                    return json.loads(value)
                def grant_account_management():
                    sql("INSERT INTO control.account_manager_grants(account_id,organization_id) VALUES(:'witness',:'org');",
                        '-v', 'witness=' + witness_account)
                def operations_state():
                    value = sql("""SELECT json_build_object('account',i.id,'active',i.is_active,'membership_active',m.is_active,
 'identity_active',x.is_active,'activated_at',a.activated_at,'activated_by',a.activated_by,
 'sessions',coalesce((SELECT json_agg(json_build_object('id',s.id,'auth',extract(epoch FROM s.authenticated_at)::bigint,
 'deadline',extract(epoch FROM s.expires_at)::bigint,'revoked',s.revoked_at IS NOT NULL) ORDER BY s.id)
 FROM control.customer_sessions s WHERE s.account_id=i.id),'[]'::json),
 'audit_count',(SELECT count(*) FROM control.account_management_audit h WHERE h.target_account_id=i.id))
 FROM control.approved_enrollments a JOIN control.identity_accounts i ON i.id=a.account_id
 JOIN control.organization_memberships m ON m.account_id=i.id AND m.organization_id=a.organization_id
 JOIN control.external_identities x ON x.account_id=i.id AND x.issuer=a.issuer AND x.subject=a.subject
 WHERE a.request_id=:'stage_request' AND a.activated_by=:'witness';""",
                        '-v', 'stage_request=' + config['PROBE_STAGE_REQUEST'], '-v', 'witness=' + witness_account)
                    if not value:
                        raise RuntimeError('Local activation evidence missing')
                    return json.loads(value)
                def suspension_state(expire_lease=False):
                    if expire_lease:
                        sql("UPDATE control.provider_suspension_reconciliation SET lease_until=clock_timestamp()-interval '1 second' WHERE request_id=:'stage_request' AND lease_id IS NOT NULL AND observed_at IS NULL;",
                            '-v', 'stage_request=' + config['PROBE_STAGE_REQUEST'])
                    value = sql("""SELECT json_build_object('request',q.request_id,'audit',q.audit_id,
 'queued_at',q.queued_at,'observed_at',q.observed_at,'attempts',q.attempts,'leased',q.lease_id IS NOT NULL) FROM control.provider_suspension_reconciliation q
 JOIN control.account_management_audit h ON h.id=q.audit_id
 WHERE q.request_id=:'stage_request' AND h.action='account_suspended'
 AND (SELECT count(*) FROM control.provider_suspension_reconciliation)=1;""",
                        '-v', 'stage_request=' + config['PROBE_STAGE_REQUEST'])
                    if not value:
                        raise RuntimeError('Suspension reconciliation evidence missing')
                    return json.loads(value)
                def abandoned_state(recheck_missing=False):
                    if recheck_missing:
                        # Fixture advances only the scheduled recheck, never the
                        # cancellation/expiry evidence or a production clock.
                        sql("UPDATE control.abandoned_reservation_observations SET next_check_at=clock_timestamp()-interval '1 second' WHERE request_id=:'missing';",
                            '-v', 'missing=' + config['PROBE_CANCEL_MISSING_REQUEST'])
                    return json.loads(sql("""SELECT coalesce(json_agg(json_build_object(
 'request',q.request_id,'attempts',q.attempts,'result',q.last_result,'subject',q.observed_subject,
 'leased',q.lease_id IS NOT NULL,'observed_at',q.last_observed_at,'next_check_at',q.next_check_at)
 ORDER BY q.request_id),'[]'::json) FROM control.abandoned_reservation_observations q;"""))
                # Separate synthetic prior enrollment history in a fresh
                # organization. Provider target and password credential below
                # are real; no production identity or actor is created.
                expired_org, expired_req, expired_actor, expired_verifier = (str(uuid.uuid4()) for _ in range(4))
                expired_args = ('-v', 'eorg=' + expired_org, '-v', 'ereq=' + expired_req,
                                '-v', 'eactor=' + expired_actor, '-v', 'everifier=' + expired_verifier)
                def prepare_expired():
                    nonce = sql("""BEGIN;
INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
 VALUES(:'eorg','Expired enablement fixture','restaurant','active','USD','UTC','en');
INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(:'eactor',:'eorg',true),(:'everifier',:'eorg',true);
INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(:'eactor',:'eorg',true),(:'everifier',:'eorg',true);
INSERT INTO control.external_identities(issuer,subject,account_id,is_active)
 VALUES(:'issuer',:'eactor',:'eactor',true),(:'issuer',:'everifier',:'everifier',true);
INSERT INTO control.enrollment_approver_grants(account_id,organization_id) VALUES(:'eactor',:'eorg'),(:'everifier',:'eorg');
INSERT INTO control.enrollment_handoff_verifier_grants(account_id,organization_id) VALUES(:'everifier',:'eorg');
INSERT INTO control.enrollment_activator_grants(account_id,organization_id) VALUES(:'everifier',:'eorg');
SELECT control.issue_customer_session(:'issuer',:'eactor','fixture-device',:'eorg',date_trunc('second',transaction_timestamp())) AS actor_session \\gset
SELECT control.issue_customer_session(:'issuer',:'everifier','fixture-device',:'eorg',date_trunc('second',transaction_timestamp())) AS verifier_session \\gset
SELECT control.reserve_provider_enrollment(:'ereq',:'eorg',:'issuer',:'eactor','fixture-device');
COMMIT;""", *expired_args)
                    return {'org': expired_org, 'request': expired_req, 'nonce': str(uuid.UUID(nonce))}
                def seed_expired(target, credential, nonce):
                    result = sql("""BEGIN;
SELECT control.bind_provider_enrollment(:'ereq',:'eorg',:'issuer',:'eactor','fixture-device',:'enonce',:'etarget');
SELECT control.stage_reserved_provider_enrollment(:'ereq',:'eorg',:'issuer',:'eactor','fixture-device',:'enonce',:'etarget') IS NOT NULL;
SELECT sha256(convert_to(gen_random_uuid()::text,'UTF8')) AS digest \\gset
SELECT control.issue_credential_setup_authorization(:'ereq',:'eorg',:'issuer',:'eactor','fixture-device',:'enonce',:'etarget',:'digest');
SELECT control.claim_credential_setup_authorization(:'ereq',:'eorg',:'issuer',:'eactor','fixture-device',:'enonce',:'etarget',:'digest');
SELECT control.begin_initial_credential_write(:'ereq',:'eorg',:'issuer',:'eactor','fixture-device',:'enonce',:'etarget',:'digest');
SELECT control.observe_initial_credential_write(:'ereq',:'eorg',:'issuer',:'eactor','fixture-device',:'enonce',:'etarget',:'digest',:'ecredential');
SELECT control.issue_recipient_handoff(:'ereq',:'eorg',:'issuer',:'eactor','fixture-device',:'enonce',:'etarget',:'ecredential',:'digest');
SELECT control.confirm_recipient_handoff(:'ereq',:'eorg',:'issuer',:'eactor','fixture-device',:'enonce',:'etarget',:'ecredential',:'digest');
SELECT control.attest_independent_handoff(:'ereq',:'eorg',:'issuer',:'everifier','fixture-device',:'enonce',:'etarget',:'ecredential');
SELECT control.begin_recipient_password_setup(:'ereq',:'eorg',:'issuer',:'everifier','fixture-device',:'enonce',:'etarget',:'ecredential');
SELECT control.observe_recipient_password_setup(:'ereq',:'eorg',:'issuer',:'everifier','fixture-device',:'enonce',:'etarget',:'ecredential');
SELECT control.begin_provider_enablement(:'ereq',:'eorg',:'issuer',:'everifier','fixture-device',:'enonce',:'etarget',:'ecredential');
SELECT control.observe_provider_enablement(:'ereq',:'eorg',:'issuer',:'everifier','fixture-device',:'enonce',:'etarget',:'ecredential');
COMMIT;""", *expired_args, '-v', 'etarget=' + target, '-v', 'ecredential=' + credential, '-v', 'enonce=' + nonce)
                    if result.splitlines() != ['t'] * 13:
                        raise RuntimeError('Synthetic expired enablement history setup failed')
                def expired_state(action=None):
                    if action == 'expire':
                        # Same disposable clock simulation as the rollback test.
                        sql("""UPDATE control.recipient_handoff_challenges SET issued_at=issued_at-interval '1 hour',
 expires_at=expires_at-interval '1 hour',confirmed_at=confirmed_at-interval '1 hour' WHERE request_id=:'ereq';""", *expired_args)
                    elif action == 'recheck':
                        sql("UPDATE control.expired_enablement_reconciliation SET next_check_at=clock_timestamp()-interval '1 second' WHERE request_id=:'ereq';", *expired_args)
                    elif action == 'expire-lease':
                        sql("UPDATE control.expired_enablement_reconciliation SET lease_until=clock_timestamp()-interval '1 second' WHERE request_id=:'ereq' AND lease_id IS NOT NULL;", *expired_args)
                    elif action is not None:
                        raise RuntimeError('Unexpected fixture clock action')
                    return json.loads(sql("""SELECT json_build_object(
 'eligible',EXISTS(SELECT 1 FROM control.expired_enablement_targets WHERE request_id=:'ereq'),
 'observations',coalesce((SELECT json_agg(json_build_object('request',q.request_id,'attempts',q.attempts,
 'observed_at',q.last_disabled_at,'leased',q.lease_id IS NOT NULL,'next_check_at',q.next_check_at))
 FROM control.expired_enablement_reconciliation q),'[]'::json),
 'inactive',EXISTS(SELECT 1 FROM control.approved_enrollments a JOIN control.identity_accounts i ON i.id=a.account_id
 JOIN control.organization_memberships m ON m.account_id=i.id AND m.organization_id=a.organization_id
 JOIN control.external_identities x ON x.account_id=i.id AND x.issuer=a.issuer AND x.subject=a.subject
 WHERE a.request_id=:'ereq' AND a.activated_at IS NULL AND NOT i.is_active AND NOT m.is_active AND NOT x.is_active
 AND NOT EXISTS(SELECT 1 FROM control.customer_sessions s WHERE s.account_id=i.id)));""", *expired_args))
                yield config, reservation_state, restart, cancellation_state, staging_state, credential_state, initial_write_state, handoff_state, seed_witness, witness_state, recipient_password_state, grant_enablement, enablement_state, target_login_state, grant_account_management, operations_state, suspension_state, abandoned_state, prepare_expired, seed_expired, expired_state
                return
            if with_enrollment_writer:
                # A fixture-only login may stage but never approve, activate or issue sessions.
                actor_part = enrollment_actor_token.split('.')[1]
                actor_claims = json.loads(base64.urlsafe_b64decode(actor_part + '=' * (-len(actor_part) % 4)))
                if actor_claims.get('iss') != issuer or actor_claims.get('sub') == subject:
                    raise RuntimeError('Invalid fixture approver identity')
                # Decoded values solely seed the fixture; the C# adapter consumes verified claims.
                actor_subject = actor_claims.get('sub')
                actor_sid = actor_claims.get('sid')
                # OIDC subject/session identifiers are opaque, not necessarily UUIDs.
                # Preserve their exact value and pass them through quoted psql variables.
                if any(not isinstance(value, str) or not value.strip() or len(value) > 512
                       or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
                       for value in (actor_subject, actor_sid)):
                    raise RuntimeError('Invalid fixture approver identifiers')
                low_part = enrollment_low_actor_token.split('.')[1]
                low_claims = json.loads(base64.urlsafe_b64decode(low_part + '=' * (-len(low_part) % 4)))
                low_sid = low_claims.get('sid')
                if (low_claims.get('iss') != issuer or low_claims.get('sub') != actor_subject
                        or not isinstance(low_sid, str) or not low_sid.strip() or len(low_sid) > 512
                        or any(ord(ch) < 32 or ord(ch) == 127 for ch in low_sid)
                        or low_sid == actor_sid):
                    raise RuntimeError('Invalid password-only approver fixture session')
                activation_password = secrets.token_hex(32)
                approval_password = secrets.token_hex(32)
                enrollment_password = secrets.token_hex(32)
                enrollment_request = str(uuid.uuid4())
                actor = str(uuid.uuid4())
                run('exec', '-T', 'postgres', 'sh', '-ec',
                    'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
                    input_text=f"""BEGIN;
CREATE ROLE platform_enrollment_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{enrollment_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_enrollment_runtime;
GRANT USAGE ON SCHEMA control TO platform_enrollment_runtime;
GRANT EXECUTE ON FUNCTION control.stage_customer_enrollment(uuid,uuid,text,text) TO platform_enrollment_runtime;
CREATE ROLE platform_enrollment_approval_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{approval_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_enrollment_approval_runtime;
GRANT USAGE ON SCHEMA control TO platform_enrollment_approval_runtime;
GRANT EXECUTE ON FUNCTION control.approve_customer_enrollment(uuid,uuid,text,text,text,text,text), control.cancel_customer_enrollment(uuid,uuid,text,text,text) TO platform_enrollment_approval_runtime;
CREATE ROLE platform_enrollment_activation_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{activation_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_enrollment_activation_runtime;
GRANT USAGE ON SCHEMA control TO platform_enrollment_activation_runtime;
GRANT EXECUTE ON FUNCTION control.activate_customer_enrollment(uuid,uuid,text,text,text) TO platform_enrollment_activation_runtime;
COMMIT;""")
                sql("""
INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
VALUES (:'org','Enrollment fixture A','restaurant','active','USD','UTC','en'),
       (:'other_org','Enrollment fixture B','restaurant','active','USD','UTC','en');
""")
                # Seed only the actor grant and local session, not the approval.
                sql(f"""
INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES ('{actor}',:'org',true);
INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES ('{actor}',:'org',true);
INSERT INTO control.enrollment_approver_grants(account_id,organization_id) VALUES ('{actor}',:'org');
INSERT INTO control.enrollment_activator_grants(account_id,organization_id) VALUES ('{actor}',:'org');
INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES (:'issuer',:'actor_subject','{actor}',true);
""", '-v', 'actor_subject=' + actor_subject)
                if sql("SELECT control.issue_customer_session(:'issuer',:'actor_subject',:'actor_sid',:'org',to_timestamp(:'actor_auth'::double precision)) IS NOT NULL;",
                       '-v', 'actor_subject=' + actor_subject, '-v', 'actor_sid=' + actor_sid, '-v', 'actor_auth=' + str(actor_claims['auth_time'])) != 't':
                    raise RuntimeError('Fixture approver session failed')
                if sql("SELECT control.issue_customer_session(:'issuer',:'actor_subject',:'actor_sid',:'org',to_timestamp(:'actor_auth'::double precision)) IS NOT NULL;",
                       '-v', 'actor_subject=' + actor_subject, '-v', 'actor_sid=' + low_sid, '-v', 'actor_auth=' + str(low_claims['auth_time'])) != 't':
                    raise RuntimeError('Fixture password-only approver session failed')
                config['PROBE_LOW_MFA_REQUEST'] = str(uuid.uuid4())
                privileges = sql("""SELECT
has_function_privilege('platform_enrollment_runtime','control.stage_customer_enrollment(uuid,uuid,text,text)','EXECUTE'),
has_function_privilege('platform_enrollment_runtime','control.approve_customer_enrollment(uuid,uuid,text,text,text,text,text)','EXECUTE'),
has_function_privilege('platform_enrollment_runtime','control.cancel_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_enrollment_runtime','control.issue_customer_session(text,text,text,uuid,timestamptz)','EXECUTE'),
has_table_privilege('platform_enrollment_runtime','control.approved_enrollments','SELECT'),
has_table_privilege('platform_enrollment_runtime','control.identity_accounts','UPDATE'),
has_function_privilege('platform_enrollment_approval_runtime','control.approve_customer_enrollment(uuid,uuid,text,text,text,text,text)','EXECUTE'),
has_function_privilege('platform_enrollment_approval_runtime','control.stage_customer_enrollment(uuid,uuid,text,text)','EXECUTE'),
has_function_privilege('platform_enrollment_approval_runtime','control.cancel_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE'),
has_table_privilege('platform_enrollment_approval_runtime','control.approved_enrollments','UPDATE'),
has_function_privilege('platform_enrollment_runtime','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_enrollment_approval_runtime','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_enrollment_activation_runtime','control.activate_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_enrollment_activation_runtime','control.approve_customer_enrollment(uuid,uuid,text,text,text,text,text)','EXECUTE'),
has_function_privilege('platform_enrollment_activation_runtime','control.cancel_customer_enrollment(uuid,uuid,text,text,text)','EXECUTE'),
has_function_privilege('platform_enrollment_activation_runtime','control.stage_customer_enrollment(uuid,uuid,text,text)','EXECUTE'),
has_function_privilege('platform_enrollment_activation_runtime','control.issue_customer_session(text,text,text,uuid,timestamptz)','EXECUTE'),
has_table_privilege('platform_enrollment_activation_runtime','control.identity_accounts','UPDATE'),
has_table_privilege('platform_enrollment_activation_runtime','control.enrollment_activator_grants','INSERT');""")
                if privileges != 't|f|f|f|f|f|t|f|t|f|f|f|t|f|f|f|f|f|f':
                    raise RuntimeError('Enrollment runtime privilege isolation failed')
                config['PROBE_APPROVAL_CONNECTION'] = (
                    f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_enrollment_approval_runtime;Password={approval_password};SSL Mode=Disable')
                config['PROBE_ACTIVATION_CONNECTION'] = (
                    f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_enrollment_activation_runtime;Password={activation_password};SSL Mode=Disable')
                config['PROBE_ENROLLMENT_REQUEST'] = enrollment_request
                config['PROBE_CANCEL_REQUEST'] = str(uuid.uuid4())
                config['PROBE_PENDING_REQUEST'] = str(uuid.uuid4())
                config['PROBE_AFTER_LOGOUT_REQUEST'] = str(uuid.uuid4())
                config['PROBE_UNAVAILABLE_REQUEST'] = str(uuid.uuid4())
                config['PROBE_ENROLLMENT_CONNECTION'] = (
                    f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_enrollment_runtime;Password={enrollment_password};SSL Mode=Disable')
                def check_state(activated=False):
                    counts = sql("""SELECT
(SELECT count(*) FROM control.identity_accounts WHERE organization_id=:'org' AND NOT is_active),
(SELECT count(*) FROM control.identity_accounts),
(SELECT count(*) FROM control.organization_memberships WHERE organization_id=:'org' AND NOT is_active),
(SELECT count(*) FROM control.external_identities WHERE issuer=:'issuer' AND subject=:'subject' AND NOT is_active),
(SELECT count(*) FROM control.approved_enrollments r JOIN control.customer_sessions s ON s.id=r.approved_session_id AND s.account_id=r.approved_by WHERE r.organization_id=:'org' AND r.staged_at IS NOT NULL),
(SELECT count(*) FROM control.customer_sessions),
(SELECT count(*) FROM control.approved_enrollments),
(SELECT count(*) FROM control.customer_sessions WHERE revoked_at IS NULL),
(SELECT count(*) FROM control.approved_enrollments r JOIN control.customer_sessions s ON s.id=r.cancelled_session_id AND s.account_id=r.cancelled_by
 WHERE r.request_id=:'cancel_request' AND r.organization_id=:'org' AND r.cancelled_at IS NOT NULL AND r.staged_at IS NULL
 AND r.approved_by=r.cancelled_by AND r.approved_session_id=r.cancelled_session_id),
(SELECT count(*) FROM control.approved_enrollments WHERE request_id=:'pending_request' AND organization_id=:'org' AND cancelled_at IS NULL AND staged_at IS NULL),
(SELECT count(*) FROM control.approved_enrollments r JOIN control.customer_sessions s ON s.id=r.activated_session_id AND s.account_id=r.activated_by
 WHERE r.request_id=:'activation_request' AND r.activated_by=r.approved_by AND r.activated_session_id=r.approved_session_id AND r.activated_at IS NOT NULL),
(SELECT count(*) FROM control.account_state_audit a JOIN control.approved_enrollments r ON r.account_id=a.account_id
 WHERE r.request_id=:'activation_request' AND a.event_type='reactivated'),
(SELECT count(*) FROM control.customer_sessions s JOIN control.approved_enrollments r ON r.account_id=s.account_id
 WHERE r.request_id=:'activation_request');""",
                    '-v', 'cancel_request=' + config['PROBE_CANCEL_REQUEST'], '-v', 'pending_request=' + config['PROBE_PENDING_REQUEST'],
                    '-v', 'activation_request=' + enrollment_request)
                    expected = '0|2|0|0|1|2|3|2|1|1|1|1|0' if activated else '1|2|1|1|1|2|3|2|1|1|0|0|0'
                    if counts != expected:
                        raise RuntimeError('Live enrollment state mismatch')
                    if not activated:
                        print('PASS: live enrollment persisted one inactive account and no session for it with isolated writers', flush=True)
                    else:
                        print('PASS: provider-denied requests left no approval rows while local approver session remained active', flush=True)
                        print('PASS: exact cancelled request audit persisted and pending request remained unchanged after provider logout', flush=True)
                        print('PASS: one committed activation audit, no extra sessions and preserved cancellation/pending state', flush=True)
                yield config, check_state
                check_state(activated=True)
                return
            if with_receipt_writer:
                # The login role exists only inside this uniquely named disposable
                # test database. It cannot issue sessions or change tables directly.
                writer_password = secrets.token_hex(32)
                run('exec', '-T', 'postgres', 'sh', '-ec',
                    'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -h 127.0.0.1 -U platform_bootstrap -d platform_control -v ON_ERROR_STOP=1',
                    input_text=f"""BEGIN;
CREATE ROLE platform_logout_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD '{writer_password}';
GRANT CONNECT ON DATABASE platform_control TO platform_logout_runtime;
GRANT USAGE ON SCHEMA control TO platform_logout_runtime;
GRANT EXECUTE ON FUNCTION control.apply_provider_logout_event(text,text,text,text) TO platform_logout_runtime;
COMMIT;""")
                config['PROBE_LOGOUT_CONNECTION'] = (
                    f'Host=127.0.0.1;Port={port};Database=platform_control;Username=platform_logout_runtime;Password={writer_password};SSL Mode=Disable')
                privileges = sql("""SELECT has_function_privilege('platform_logout_runtime','control.apply_provider_logout_event(text,text,text,text)','EXECUTE'),
has_function_privilege('platform_logout_runtime','control.issue_customer_session(text,text,text,uuid,timestamptz)','EXECUTE'),
has_function_privilege('platform_logout_runtime','control.record_provider_logout(text,text,text)','EXECUTE'),
has_table_privilege('platform_logout_runtime','control.customer_sessions','UPDATE'),
has_table_privilege('platform_logout_runtime','control.provider_logout_receipts','SELECT');""")
                if privileges != 't|f|f|f|f':
                    raise RuntimeError('Logout fixture writer privileges not isolated')
            def set_database_available(available):
                if available:
                    run('up', '-d', '--wait', 'postgres', timeout=300)
                    # Docker may reallocate a random published port after restart.
                    address = run('port', 'postgres', '5432')
                    new_host, new_port = address.rsplit(':', 1)
                    if new_host != '127.0.0.1' or not new_port.isdecimal():
                        raise RuntimeError('Unexpected recovered database binding')
                    config['PROBE_CONTROL_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={new_port};Database=platform_control;Username=platform_runtime;Password={passwords["PLATFORM_RUNTIME_PASSWORD"]};SSL Mode=Disable')
                    config['PROBE_LOGOUT_CONNECTION'] = (
                        f'Host=127.0.0.1;Port={new_port};Database=platform_control;Username=platform_logout_runtime;Password={writer_password};SSL Mode=Disable')
                    recovered = sql("""SELECT
 (SELECT count(*) FROM control.customer_sessions WHERE id=:'session' AND revoked_at IS NULL),
 (SELECT count(*) FROM control.provider_logout_receipts);""")
                    if recovered != '1|0':
                        raise RuntimeError('Database restart did not preserve active session and empty receipts')
                    print('PASS: database restart preserved active session and no receipt; loopback connection refreshed', flush=True)
                else:
                    run('stop', 'postgres')

            if with_receipt_writer:
                def prepare_restore():
                    return quarantined_restore(run, sql, issuer, subject, sid, org, session, auth)
                yield config, seed, revoke, suspend, set_database_available, prepare_restore
            else:
                yield config, seed, revoke, suspend
            if with_receipt_writer:
                counts = sql("""SELECT
 (SELECT count(*) FROM control.provider_logout_receipts WHERE issuer=:'issuer' AND subject=:'subject' AND provider_session_id=:'sid'),
 (SELECT count(*) FROM control.provider_session_logout_barriers WHERE issuer=:'issuer' AND subject=:'subject' AND provider_session_id=:'sid'),
 (SELECT count(*) FROM control.session_lifecycle_audit WHERE session_id=:'session' AND event_type='revoked'),
 (SELECT count(*) FROM control.customer_sessions WHERE id=:'session' AND revoked_at IS NOT NULL);""")
                if counts != '1|1|1|1':
                    raise RuntimeError('Concurrent live logout receipt, barrier and audit mismatch')
                print('PASS: one durable receipt, logout barrier and revocation audit after concurrent retries; scoped writer privileges', flush=True)
                verify_independent_recovery(run, sql, prefix, work, env, issuer, subject, sid, org, other_org, root, auth)
        finally:
            run('down', '-v', '--remove-orphans')
            print('PASS: disposable live control database removed', flush=True)
