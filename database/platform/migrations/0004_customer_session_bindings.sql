-- Bind an external provider session to exactly one internal customer session.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=4 AND name='customer_session_bindings') AS already_applied \gset
\if :already_applied
\echo 'Migration 0004 already applied.'
\else
ALTER TABLE control.external_identities ADD CONSTRAINT uq_external_identity_account UNIQUE (issuer, subject, account_id);
ALTER TABLE control.customer_sessions ADD CONSTRAINT uq_customer_session_account UNIQUE (id, account_id);
CREATE TABLE control.customer_session_bindings (
    issuer text COLLATE "C" NOT NULL,
    subject text COLLATE "C" NOT NULL,
    provider_session_id text COLLATE "C" NOT NULL CHECK (char_length(provider_session_id) BETWEEN 1 AND 512 AND btrim(provider_session_id) <> ''),
    account_id uuid NOT NULL,
    session_id uuid NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer, subject, provider_session_id),
    FOREIGN KEY (issuer, subject, account_id) REFERENCES control.external_identities(issuer, subject, account_id) ON DELETE RESTRICT,
    FOREIGN KEY (session_id, account_id) REFERENCES control.customer_sessions(id, account_id) ON DELETE RESTRICT
);
GRANT SELECT ON control.customer_session_bindings TO platform_runtime;
INSERT INTO control.schema_migrations(version,name) VALUES (4,'customer_session_bindings');
\endif
COMMIT;
