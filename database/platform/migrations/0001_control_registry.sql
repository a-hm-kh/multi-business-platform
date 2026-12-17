-- PostgreSQL 17, execute as platform_migrator, not the application role.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
CREATE TABLE IF NOT EXISTS control.schema_migrations (
    version integer PRIMARY KEY CHECK (version > 0),
    name text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=1 AND name='control_registry') AS already_applied \gset
\if :already_applied
\echo 'Migration 0001 already applied.'
\else
CREATE TABLE control.templates (
    code text PRIMARY KEY CHECK (code ~ '^[a-z][a-z0-9_]{1,39}$')
);
-- Specification-defined reference values, not demonstration customer records.
INSERT INTO control.templates(code) VALUES ('restaurant'),('pharmacy'),('retail'),('supermarket'),('ecommerce');
CREATE TABLE control.organizations (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 200),
    template_code text NOT NULL REFERENCES control.templates(code) ON DELETE RESTRICT,
    status text NOT NULL CHECK (status IN ('requested','provisioning','verified','active','suspended','failed')),
    base_currency text NOT NULL CHECK (base_currency ~ '^[A-Z]{3}$'),
    time_zone text NOT NULL CHECK (length(time_zone) BETWEEN 1 AND 100),
    language text NOT NULL CHECK (language IN ('ar','en')),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE control.tenant_databases (
    organization_id uuid PRIMARY KEY REFERENCES control.organizations(id) ON DELETE RESTRICT,
    server_ref text NOT NULL CHECK (length(btrim(server_ref)) > 0),
    database_name text NOT NULL CHECK (database_name ~ '^[a-z][a-z0-9_]{0,62}$'),
    credential_ref text NOT NULL UNIQUE CHECK (length(btrim(credential_ref)) > 0),
    schema_version integer NOT NULL CHECK (schema_version >= 0),
    UNIQUE (server_ref, database_name)
);
GRANT SELECT ON control.schema_migrations, control.templates, control.organizations, control.tenant_databases TO platform_runtime;
INSERT INTO control.schema_migrations(version,name) VALUES (1,'control_registry');
\endif
COMMIT;
