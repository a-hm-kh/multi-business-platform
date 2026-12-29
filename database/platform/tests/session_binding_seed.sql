-- Only executed against the disposable empty control stack by smoke-test.py.
BEGIN;
DO $guard$
BEGIN
    IF EXISTS (SELECT 1 FROM control.organizations) OR EXISTS (SELECT 1 FROM control.identity_accounts)
       OR EXISTS (SELECT 1 FROM control.external_identities) OR EXISTS (SELECT 1 FROM control.customer_session_bindings) THEN
        RAISE EXCEPTION 'Session probe requires an empty disposable registry';
    END IF;
END
$guard$;
INSERT INTO control.identity_accounts(id,is_active)
SELECT ('00000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid, i<>2 FROM generate_series(1,10) i;
INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
SELECT ('10000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid, 'Session fixture ' || i,
       'restaurant', CASE WHEN i=5 THEN 'suspended' ELSE 'active' END,'USD','UTC','en'
FROM generate_series(1,10) i;
INSERT INTO control.organization_memberships(account_id,organization_id,is_active)
SELECT ('00000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid,
       ('10000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid, i<>4 FROM generate_series(1,10) i;
INSERT INTO control.external_identities(issuer,subject,account_id,is_active)
SELECT CASE WHEN i=10 THEN 'https://other.invalid/business' ELSE 'https://fixture.invalid/business' END,
       'Subject-' || CASE WHEN i=10 THEN 1 ELSE i END,
       ('00000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid, i<>3 FROM generate_series(1,10) i;
INSERT INTO control.customer_sessions(id,account_id,organization_id,issued_at,expires_at,revoked_at,authenticated_at)
SELECT ('20000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid,
       ('00000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid,
       ('10000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid,
       CASE WHEN i=8 THEN now()+interval '1 hour' ELSE date_trunc('second',now()-interval '2 hours') END,
       CASE WHEN i=6 THEN now()-interval '1 hour' ELSE now()+interval '3 hours' END,
       CASE WHEN i=7 THEN now()-interval '1 minute' ELSE NULL END,
       date_trunc('second',now()-interval '2 hours')
FROM generate_series(1,10) i;
INSERT INTO control.customer_session_bindings(issuer,subject,provider_session_id,account_id,session_id)
SELECT CASE WHEN i=10 THEN 'https://other.invalid/business' ELSE 'https://fixture.invalid/business' END,
       'Subject-' || CASE WHEN i=10 THEN 1 ELSE i END, 'sid-' || CASE WHEN i=10 THEN 1 ELSE i END,
       ('00000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid,
       ('20000000-0000-4000-8000-' || lpad(i::text,12,'0'))::uuid
FROM generate_series(1,10) i WHERE i<>9;
DO $constraints$
BEGIN
    BEGIN
        INSERT INTO control.customer_session_bindings(issuer,subject,provider_session_id,account_id,session_id)
        VALUES ('https://fixture.invalid/business','Subject-1','sid-foreign','00000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000009');
        RAISE EXCEPTION 'Cross-account session binding unexpectedly accepted';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO control.customer_session_bindings(issuer,subject,provider_session_id,account_id,session_id)
        VALUES ('https://fixture.invalid/business','Subject-1','sid-foreign','00000000-0000-4000-8000-000000000009','20000000-0000-4000-8000-000000000009');
        RAISE EXCEPTION 'Cross-account identity binding unexpectedly accepted';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO control.customer_session_bindings(issuer,subject,provider_session_id,account_id,session_id)
        VALUES ('https://fixture.invalid/business','Subject-1','sid-other','00000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000001');
        RAISE EXCEPTION 'Duplicate internal session binding unexpectedly accepted';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
END
$constraints$;
COMMIT;
