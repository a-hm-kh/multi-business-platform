-- Rollback-only fixtures; no real identities or secrets.
BEGIN;
DO $test$
DECLARE
    a uuid := gen_random_uuid();
    b uuid := gen_random_uuid();
    missing uuid := gen_random_uuid();
    issuer_a text := 'https://fixture.invalid/realms/business';
    issuer_b text := 'https://other.invalid/realms/business';
    subject_a text := 'OpaqueSubject';
BEGIN
    INSERT INTO control.identity_accounts(id,is_active) VALUES (a,true),(b,false);
    INSERT INTO control.external_identities(issuer,subject,account_id) VALUES (issuer_a,subject_a,a);
    IF EXISTS (SELECT 1 FROM control.external_identities WHERE issuer=issuer_a AND subject=subject_a AND is_active) THEN
        RAISE EXCEPTION 'External mapping must default inactive';
    END IF;
    INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES
        (issuer_b,subject_a,b,true),(issuer_a,lower(subject_a),b,true);
    BEGIN
        INSERT INTO control.external_identities(issuer,subject,account_id) VALUES (issuer_a,subject_a,b);
        RAISE EXCEPTION 'Duplicate issuer/subject unexpectedly accepted';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO control.external_identities(issuer,subject,account_id) VALUES (issuer_a,'missing',missing);
        RAISE EXCEPTION 'Unknown account unexpectedly accepted';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO control.external_identities(issuer,subject,account_id) VALUES (issuer_a,' ',a);
        RAISE EXCEPTION 'Blank subject unexpectedly accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO control.external_identities(issuer,subject,account_id) VALUES (issuer_a,repeat('x',513),a);
        RAISE EXCEPTION 'Oversized subject unexpectedly accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        DELETE FROM control.identity_accounts WHERE id=a;
        RAISE EXCEPTION 'Linked account unexpectedly deleted';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    UPDATE control.external_identities SET is_active=true WHERE issuer=issuer_a AND subject=subject_a;
    IF (SELECT count(*) FROM control.external_identities e JOIN control.identity_accounts u ON e.account_id=u.id
        WHERE e.issuer=issuer_a AND e.subject=subject_a AND e.is_active AND u.is_active) <> 1 THEN
        RAISE EXCEPTION 'Expected exact active identity';
    END IF;
    IF EXISTS (SELECT 1 FROM control.external_identities e JOIN control.identity_accounts u ON e.account_id=u.id
        WHERE e.issuer=issuer_b AND e.subject=subject_a AND e.is_active AND u.is_active) THEN
        RAISE EXCEPTION 'Inactive account unexpectedly eligible';
    END IF;
END
$test$;
ROLLBACK;
