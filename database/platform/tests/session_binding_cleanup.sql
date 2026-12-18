BEGIN;
DELETE FROM control.customer_session_bindings WHERE account_id IN (SELECT ('00000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid FROM generate_series(1,10) i);
DELETE FROM control.customer_sessions WHERE account_id IN (SELECT ('00000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid FROM generate_series(1,10) i);
DELETE FROM control.external_identities WHERE account_id IN (SELECT ('00000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid FROM generate_series(1,10) i);
DELETE FROM control.organization_memberships WHERE account_id IN (SELECT ('00000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid FROM generate_series(1,10) i);
DELETE FROM control.identity_accounts WHERE id IN (SELECT ('00000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid FROM generate_series(1,10) i);
DELETE FROM control.organizations WHERE id IN (SELECT ('10000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid FROM generate_series(1,10) i);
COMMIT;
