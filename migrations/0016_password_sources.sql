-- Password managers that secretd keeps logins in step with.
--
-- A source is an account on a Vaultwarden (or Bitwarden) server. Its master
-- password and API key secret are sealed together in `secrets_sealed` (bound to
-- the row; see passwords::sources). Each sync writes the account's logins into
-- the `secret` mount under `folder`, and records in password_source_items which
-- remote item became which secret, and at which version, so a later sync can
-- remove a login that is gone from the account, unless someone changed it here.
CREATE TABLE password_sources (
    id               UUID PRIMARY KEY,
    org_id           UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    kind             TEXT NOT NULL CHECK (kind IN ('vaultwarden')),
    name             TEXT NOT NULL,
    server_url       TEXT NOT NULL,
    email            TEXT NOT NULL,
    client_id        TEXT,
    secrets_sealed   BYTEA NOT NULL,
    folder           TEXT NOT NULL,
    interval_minutes INTEGER NOT NULL CHECK (interval_minutes BETWEEN 5 AND 10080),
    remove_missing   BOOLEAN NOT NULL DEFAULT TRUE,
    enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    created_by       UUID,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    next_run_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_run_at      TIMESTAMPTZ,
    last_success_at  TIMESTAMPTZ,
    last_error       TEXT,
    last_report      JSONB,
    UNIQUE (org_id, name)
);
CREATE INDEX idx_password_sources_due ON password_sources (next_run_at) WHERE enabled;

CREATE TABLE password_source_items (
    source_id  UUID NOT NULL REFERENCES password_sources(id) ON DELETE CASCADE,
    remote_id  TEXT NOT NULL,
    secret_id  UUID NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    -- The secret's folder ("/logins/github.com/") and name, as written.
    path       TEXT NOT NULL,
    name       TEXT NOT NULL,
    version    INTEGER NOT NULL,
    revision   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (source_id, remote_id)
);
