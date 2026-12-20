#!/usr/bin/env bash
set -euo pipefail
: "${PLATFORM_MIGRATOR_PASSWORD:?Missing migration credential}"
: "${PLATFORM_RUNTIME_PASSWORD:?Missing runtime credential}"
# Executed only by the official PostgreSQL entrypoint on a fresh development volume.
psql --no-psqlrc --set ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv migrator_password PLATFORM_MIGRATOR_PASSWORD
\getenv runtime_password PLATFORM_RUNTIME_PASSWORD
BEGIN;
CREATE ROLE platform_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD :'migrator_password';
CREATE ROLE platform_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD :'runtime_password';
CREATE ROLE platform_session_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE platform_enrollment_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
REVOKE ALL ON DATABASE platform_control FROM PUBLIC;
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;
GRANT CONNECT ON DATABASE platform_control TO platform_migrator, platform_runtime;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA control AUTHORIZATION platform_migrator;
GRANT USAGE ON SCHEMA control TO platform_runtime, platform_session_writer, platform_enrollment_writer;
COMMIT;
SQL
