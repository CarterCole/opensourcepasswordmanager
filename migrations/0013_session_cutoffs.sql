-- A change to a person's folder grants ends their sessions and tokens at once: any
-- that were issued before `valid_after` stop working. They sign in again and get the
-- grants they still hold (src/auth/grants.rs).
CREATE TABLE session_cutoffs (
    user_id      UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    valid_after  TIMESTAMPTZ NOT NULL
);

-- The Kith groups a person last signed in with. A folder grant to a group reaches
-- the people listed here when it changes.
CREATE TABLE user_groups (
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_name  TEXT NOT NULL,
    PRIMARY KEY (user_id, group_name)
);

CREATE INDEX idx_user_groups_name ON user_groups(group_name);
