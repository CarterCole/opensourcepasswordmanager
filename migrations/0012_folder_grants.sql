-- Folder grants: a user, or a group from the identity provider, may use a folder
-- (a path glob such as `secret/finance/*`) with the listed capabilities. They are
-- read at sign-in and turned into policy rules on the session (src/auth/grants.rs).
CREATE TABLE folder_grants (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    principal_kind  TEXT NOT NULL CHECK (principal_kind IN ('user', 'group')),
    principal       TEXT NOT NULL,      -- a user id, or a group name from the provider
    path            TEXT NOT NULL,      -- e.g. secret/finance/*
    capabilities    TEXT NOT NULL,      -- e.g. read,list
    created_by      UUID,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, principal_kind, principal, path)
);

CREATE INDEX idx_folder_grants_principal ON folder_grants(principal_kind, principal);
