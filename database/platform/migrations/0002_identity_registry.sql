-- Provider-neutral account, membership and customer session metadata.
-- No credentials, password hashes, bearer tokens or provider selection.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=2 AND name='identity_registry') AS already_applied \gset
\if :already_applied
\echo 'Migration 0002 already applied.'
\else
CREATE TABLE control.identity_accounts (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    is_active boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE control.organization_memberships (
    account_id uuid NOT NULL REFERENCES control.identity_accounts(id) ON DELETE RESTRICT,
    organization_id uuid NOT NULL REFERENCES control.organizations(id) ON DELETE RESTRICT,
    is_active boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, organization_id)
);
CREATE INDEX ix_memberships_organization ON control.organization_memberships (organization_id);
CREATE TABLE control.customer_sessions (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    account_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz NULL,
    CHECK (organization_id <> '00000000-0000-0000-0000-000000000000'),
    CHECK (expires_at > issued_at),
    CHECK (revoked_at IS NULL OR revoked_at >= issued_at),
    FOREIGN KEY (account_id, organization_id)
        REFERENCES control.organization_memberships(account_id, organization_id) ON DELETE RESTRICT
);
CREATE INDEX ix_customer_sessions_membership ON control.customer_sessions (account_id, organization_id);
CREATE INDEX ix_customer_sessions_expiry ON control.customer_sessions (expires_at);
GRANT SELECT ON control.identity_accounts, control.organization_memberships, control.customer_sessions TO platform_runtime;
INSERT INTO control.schema_migrations(version,name) VALUES (2,'identity_registry');
\endif
COMMIT;
