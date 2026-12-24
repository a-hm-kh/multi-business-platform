-- Executed only in a disposable test stack as the migration role.
-- The entire fixture is rolled back; no accounts or customer data persist.
BEGIN;
DO $test$
DECLARE
    a uuid := gen_random_uuid();
    b uuid := gen_random_uuid();
    org_a uuid := gen_random_uuid();
    org_b uuid := gen_random_uuid();
    sid uuid := gen_random_uuid();
    t timestamptz := now();
BEGIN
    INSERT INTO control.identity_accounts(id) VALUES (a), (b);
    IF EXISTS (SELECT 1 FROM control.identity_accounts WHERE id IN (a,b) AND is_active) THEN
        RAISE EXCEPTION 'New accounts must default to inactive';
    END IF;
    INSERT INTO control.organizations(id,name,template_code,status,base_currency,time_zone,language)
        VALUES (org_a,'Integration fixture A','restaurant','requested','USD','UTC','en'),
               (org_b,'Integration fixture B','retail','requested','USD','UTC','en');
    INSERT INTO control.organization_memberships(account_id,organization_id) VALUES (a,org_a),(b,org_b);
    IF EXISTS (SELECT 1 FROM control.organization_memberships WHERE account_id IN (a,b) AND is_active) THEN
        RAISE EXCEPTION 'New memberships must default to inactive';
    END IF;
    INSERT INTO control.customer_sessions(id,account_id,organization_id,issued_at,expires_at,authenticated_at)
        VALUES (sid,a,org_a,t,t+interval '5 minutes',t);
    BEGIN
        INSERT INTO control.customer_sessions(id,account_id,organization_id,issued_at,expires_at,authenticated_at)
            VALUES (gen_random_uuid(),a,org_b,t,t+interval '5 minutes',t);
        RAISE EXCEPTION 'Cross-membership session unexpectedly accepted';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO control.customer_sessions(id,account_id,organization_id,issued_at,expires_at,authenticated_at)
            VALUES (gen_random_uuid(),a,org_a,t,t,t);
        RAISE EXCEPTION 'Zero-length session unexpectedly accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        UPDATE control.customer_sessions SET revoked_at=t-interval '1 second' WHERE id=sid;
        RAISE EXCEPTION 'Invalid revocation timestamp unexpectedly accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO control.organization_memberships(account_id,organization_id) VALUES (a,org_a);
        RAISE EXCEPTION 'Duplicate membership unexpectedly accepted';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        DELETE FROM control.organization_memberships WHERE account_id=a AND organization_id=org_a;
        RAISE EXCEPTION 'Referenced membership unexpectedly deleted';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    UPDATE control.customer_sessions SET revoked_at=t WHERE id=sid;
    IF NOT EXISTS (SELECT 1 FROM control.customer_sessions WHERE id=sid AND revoked_at=t) THEN
        RAISE EXCEPTION 'Session revocation was not persisted';
    END IF;
END
$test$;
ROLLBACK;
