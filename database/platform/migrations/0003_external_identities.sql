-- External identity mapping; issuer and subject are opaque, case-sensitive identifiers.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=3 AND name='external_identities') AS already_applied \gset
\if :already_applied
\echo 'Migration 0003 already applied.'
\else
CREATE TABLE control.external_identities (
    issuer text COLLATE "C" NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 512 AND btrim(issuer) <> ''),
    subject text COLLATE "C" NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 512 AND btrim(subject) <> ''),
    account_id uuid NOT NULL REFERENCES control.identity_accounts(id) ON DELETE RESTRICT,
    is_active boolean NOT NULL DEFAULT false,
    linked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer, subject)
);
CREATE INDEX ix_external_identities_account ON control.external_identities(account_id);
GRANT SELECT ON control.external_identities TO platform_runtime;
INSERT INTO control.schema_migrations(version,name) VALUES (3,'external_identities');
\endif
COMMIT;
