-- Explicit privileged provisioning for an existing DEVELOPMENT database.
-- Execute as bootstrap administrator before migration 0010; never reset data.
\set ON_ERROR_STOP on
BEGIN;
DO $role$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='platform_enrollment_writer') THEN
  CREATE ROLE platform_enrollment_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
 END IF;
 IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='platform_enrollment_writer'
   AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication OR rolbypassrls)) THEN
  RAISE EXCEPTION 'Existing enrollment writer has unexpected privileges';
 END IF;
 IF EXISTS (SELECT 1 FROM pg_auth_members WHERE roleid=(SELECT oid FROM pg_roles WHERE rolname='platform_enrollment_writer')
   OR member=(SELECT oid FROM pg_roles WHERE rolname='platform_enrollment_writer')) THEN
  RAISE EXCEPTION 'Unexpected enrollment writer membership';
 END IF;
END
$role$;
GRANT USAGE ON SCHEMA control TO platform_enrollment_writer;
COMMIT;
