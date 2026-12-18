-- Explicit privileged provisioning for an existing DEVELOPMENT control database.
-- Execute as the database bootstrap administrator, before migration 0005.
\set ON_ERROR_STOP on
BEGIN;
DO $role$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='platform_session_writer') THEN
  CREATE ROLE platform_session_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
 END IF;
 IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='platform_session_writer'
           AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication OR rolbypassrls)) THEN
  RAISE EXCEPTION 'Existing session writer role has unexpected privileges';
 END IF;
 IF EXISTS (SELECT 1 FROM pg_auth_members WHERE roleid=(SELECT oid FROM pg_roles WHERE rolname='platform_session_writer')
           OR member=(SELECT oid FROM pg_roles WHERE rolname='platform_session_writer')) THEN
  RAISE EXCEPTION 'Unexpected session writer role membership';
 END IF;
END
$role$;
GRANT USAGE ON SCHEMA control TO platform_session_writer;
COMMIT;
