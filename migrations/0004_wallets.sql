-- Crypto wallets, and grants that let a Kith agent identity sign with one.
--
-- The private key is sealed under the KEK (AES-256-GCM, the same as TOTP seeds) and
-- is never returned to a delegate: a delegate asks secretd to sign, within its
-- grant's limits.
CREATE TABLE wallets (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id          UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    chain           TEXT NOT NULL,           -- 'evm'
    address         TEXT NOT NULL,           -- EIP-55 form
    key_sealed      BYTEA NOT NULL,          -- [12-byte nonce][AES-GCM(KEK, key)]
    kek_id          UUID NOT NULL,
    created_by      UUID,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    archived_at     TIMESTAMPTZ,             -- no more signing; the key is kept for export
    UNIQUE (org_id, name)
);

CREATE INDEX idx_wallets_org ON wallets(org_id);

CREATE TABLE wallet_grants (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    wallet_id       UUID NOT NULL REFERENCES wallets(id) ON DELETE CASCADE,
    issuer          TEXT NOT NULL,           -- the Kith hub whose tokens it accepts
    subject         TEXT NOT NULL,           -- the delegate's DID (also in delegate)
    delegate        JSONB NOT NULL,          -- {subject, device?, instance?, require_agent}
    limits          JSONB NOT NULL,          -- {chain_ids, to, max_per_tx_wei, ...}
    note            TEXT,
    created_by      UUID,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ
);

CREATE INDEX idx_wallet_grants_wallet ON wallet_grants(wallet_id);
CREATE INDEX idx_wallet_grants_subject ON wallet_grants(issuer, subject);

-- Everything signed for a delegate. The 24-hour limits are summed from here.
CREATE TABLE wallet_signatures (
    id              BIGSERIAL PRIMARY KEY,
    wallet_id       UUID NOT NULL REFERENCES wallets(id) ON DELETE CASCADE,
    grant_id        UUID REFERENCES wallet_grants(id) ON DELETE SET NULL,
    kind            TEXT NOT NULL,           -- 'transaction' | 'message'
    chain_id        BIGINT,
    to_address      TEXT,
    value_wei       NUMERIC(78, 0),
    cost_wei        NUMERIC(78, 0) NOT NULL DEFAULT 0,  -- value + gas_limit * max_fee_per_gas
    tx_hash         TEXT,
    agent_subject   TEXT NOT NULL,
    agent_device    TEXT,
    agent_instance  TEXT,
    token_jti       TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_wallet_signatures_grant ON wallet_signatures(grant_id, created_at);
CREATE INDEX idx_wallet_signatures_wallet ON wallet_signatures(wallet_id, created_at);
