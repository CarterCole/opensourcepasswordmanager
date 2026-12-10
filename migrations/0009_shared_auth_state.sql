-- Sign-in throttling and TOTP replay tracking, shared by every instance.
--
-- Both used to live in each server's memory, so with several replicas an attacker
-- got a fresh attempt budget on each one, and a TOTP code used on one could be
-- used again on another. (Numbered 0009: 0008 is taken by the wallet fix in PR 10.)

-- One row per throttled identifier (such as "login:email:<address>"), keyed by
-- its SHA-256 so attacker-chosen identifiers have a fixed size and addresses are
-- not kept in the clear. Rows that no longer matter are purged periodically.
CREATE TABLE auth_throttle (
    key_hash      BYTEA PRIMARY KEY,
    attempts      INTEGER     NOT NULL,
    window_start  TIMESTAMPTZ NOT NULL,
    locked_until  TIMESTAMPTZ,
    -- When the row stops mattering: its window has passed and any lockout ended.
    expires_at    TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_auth_throttle_expires_at ON auth_throttle (expires_at);

-- The newest TOTP time step (Unix time / 30) the user has authenticated with. A
-- code for this step or an earlier one is refused (RFC 6238 §5.2).
ALTER TABLE users ADD COLUMN totp_last_step BIGINT;
