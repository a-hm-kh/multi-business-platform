-- AUTH-POL-01/03: trusted enrollment staging, not a public invitation endpoint.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=10 AND name='approved_enrollment') AS already_applied \gset
\if :already_applied
\echo 'Migration 0010 already applied.'
\else
CREATE TABLE control.approved_enrollments (
 request_id uuid PRIMARY KEY CHECK (request_id <> '00000000-0000-0000-0000-000000000000'),
 organization_id uuid NOT NULL REFERENCES control.organizations(id) ON DELETE RESTRICT,
 approved_by uuid NOT NULL CHECK (approved_by <> '00000000-0000-0000-0000-000000000000'),
 approved_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK (expires_at > approved_at),
 cancelled_at timestamptz,
 cancelled_by uuid,
 staged_at timestamptz,
 account_id uuid UNIQUE,
 issuer text COLLATE "C",
 subject text COLLATE "C",
 FOREIGN KEY (account_id,organization_id) REFERENCES control.identity_accounts(id,organization_id) ON DELETE RESTRICT,
 CHECK ((cancelled_at IS NULL) = (cancelled_by IS NULL)),
 CHECK (cancelled_at IS NULL OR (cancelled_at >= approved_at AND staged_at IS NULL)),
 CHECK ((staged_at IS NULL AND account_id IS NULL AND issuer IS NULL AND subject IS NULL)
     OR (staged_at IS NOT NULL AND account_id IS NOT NULL AND issuer IS NOT NULL AND subject IS NOT NULL
         AND staged_at >= approved_at AND staged_at < expires_at))
);
-- All UUIDs are internal identifiers, not bearer credentials. Only a future
-- authorized service may attest actor and verified external identity.
CREATE FUNCTION control.approve_customer_enrollment(p_request uuid,p_org uuid,p_actor uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_now timestamptz; v_row control.approved_enrollments%ROWTYPE;
BEGIN
 IF p_request IS NULL OR p_org IS NULL OR p_actor IS NULL
 OR p_request='00000000-0000-0000-0000-000000000000'
 OR p_org='00000000-0000-0000-0000-000000000000'
 OR p_actor='00000000-0000-0000-0000-000000000000' THEN RETURN false; END IF;
 PERFORM 1 FROM control.organizations WHERE id=p_org AND status='active' FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 v_now:=clock_timestamp();
 -- 24 hours is a conservative development limit, not a final invitation policy.
 INSERT INTO control.approved_enrollments(request_id,organization_id,approved_by,approved_at,expires_at)
 VALUES(p_request,p_org,p_actor,v_now,v_now+interval '24 hours') ON CONFLICT DO NOTHING;
 SELECT * INTO v_row FROM control.approved_enrollments WHERE request_id=p_request FOR UPDATE;
 RETURN FOUND AND v_row.organization_id=p_org AND v_row.approved_by=p_actor
    AND v_row.cancelled_at IS NULL AND (v_row.staged_at IS NOT NULL OR v_row.expires_at>clock_timestamp());
END
$fn$;
CREATE FUNCTION control.stage_customer_enrollment(p_request uuid,p_org uuid,p_issuer text,p_subject text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_row control.approved_enrollments%ROWTYPE; v_account uuid; v_now timestamptz;
BEGIN
 IF p_request IS NULL OR p_org IS NULL OR p_issuer IS NULL OR p_subject IS NULL
 OR char_length(p_issuer) NOT BETWEEN 1 AND 512 OR char_length(p_subject) NOT BETWEEN 1 AND 512
 OR p_issuer !~ '[^[:space:]]' OR p_subject !~ '[^[:space:]]'
 OR p_issuer ~ '[[:cntrl:]]' OR p_subject ~ '[[:cntrl:]]' THEN RETURN NULL; END IF;
 PERFORM 1 FROM control.organizations WHERE id=p_org AND status='active' FOR SHARE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT * INTO v_row FROM control.approved_enrollments
 WHERE request_id=p_request AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND OR v_row.cancelled_at IS NOT NULL THEN RETURN NULL; END IF;
 IF v_row.staged_at IS NOT NULL THEN
  IF v_row.issuer COLLATE "C"=p_issuer COLLATE "C" AND v_row.subject COLLATE "C"=p_subject COLLATE "C"
   THEN RETURN v_row.account_id; END IF;
  RETURN NULL;
 END IF;
 v_now:=clock_timestamp();
 IF v_row.expires_at<=v_now THEN RETURN NULL; END IF;
 v_account:=gen_random_uuid();
 -- A uniqueness conflict rolls back the entire subtransaction, including
 -- the account and membership. Never attach an existing provider subject.
 BEGIN
  INSERT INTO control.identity_accounts(id,organization_id,is_active) VALUES(v_account,p_org,false);
  INSERT INTO control.organization_memberships(account_id,organization_id,is_active) VALUES(v_account,p_org,false);
  INSERT INTO control.external_identities(issuer,subject,account_id,is_active) VALUES(p_issuer,p_subject,v_account,false);
 EXCEPTION WHEN unique_violation THEN RETURN NULL;
 END;
 UPDATE control.approved_enrollments SET staged_at=v_now,account_id=v_account,issuer=p_issuer,subject=p_subject
 WHERE request_id=p_request;
 RETURN v_account;
END
$fn$;
CREATE FUNCTION control.cancel_customer_enrollment(p_request uuid,p_org uuid,p_actor uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_row control.approved_enrollments%ROWTYPE;
BEGIN
 IF p_actor IS NULL OR p_actor='00000000-0000-0000-0000-000000000000' THEN RETURN false; END IF;
 SELECT * INTO v_row FROM control.approved_enrollments
 WHERE request_id=p_request AND organization_id=p_org FOR UPDATE;
 IF NOT FOUND OR v_row.staged_at IS NOT NULL THEN RETURN false; END IF;
 IF v_row.cancelled_at IS NOT NULL THEN RETURN v_row.cancelled_by=p_actor; END IF;
 UPDATE control.approved_enrollments SET cancelled_at=clock_timestamp(),cancelled_by=p_actor WHERE request_id=p_request;
 RETURN true;
END
$fn$;
REVOKE ALL ON TABLE control.approved_enrollments FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
REVOKE ALL ON FUNCTION control.approve_customer_enrollment(uuid,uuid,uuid),
 control.stage_customer_enrollment(uuid,uuid,text,text),control.cancel_customer_enrollment(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION control.approve_customer_enrollment(uuid,uuid,uuid),
 control.stage_customer_enrollment(uuid,uuid,text,text),control.cancel_customer_enrollment(uuid,uuid,uuid) TO platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES (10,'approved_enrollment');
\endif
COMMIT;
