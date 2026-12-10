-- Seed-phrase (HD) wallets: a BIP-39 mnemonic from which wallets are derived.
--
-- The mnemonic and its optional passphrase are sealed under the KEK like wallet
-- keys. Each derived account is an ordinary row in `wallets` (its derived key
-- sealed there too), so grants, limits and signing work on it unchanged.
CREATE TABLE wallet_seeds (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id              UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    words               SMALLINT NOT NULL,       -- 12, 15, 18, 21 or 24
    mnemonic_sealed     BYTEA NOT NULL,          -- [12-byte nonce][AES-GCM(KEK, words)]
    passphrase_sealed   BYTEA,                   -- the BIP-39 passphrase, if any
    kek_id              UUID NOT NULL,
    -- Account m/44'/60'/0'/0/0: names the seed, checks it on unsealing, and is
    -- typed back to confirm an export.
    first_address       TEXT NOT NULL,
    created_by          UUID,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    archived_at         TIMESTAMPTZ,
    UNIQUE (org_id, name)
);

CREATE INDEX idx_wallet_seeds_org ON wallet_seeds(org_id);

ALTER TABLE wallets
    ADD COLUMN seed_id UUID REFERENCES wallet_seeds(id) ON DELETE CASCADE,
    ADD COLUMN derivation_path TEXT,             -- canonical BIP-32 path, e.g. m/44'/60'/0'/0/0
    ADD CONSTRAINT wallets_seed_path CHECK ((seed_id IS NULL) = (derivation_path IS NULL));

CREATE UNIQUE INDEX idx_wallets_seed_path ON wallets(seed_id, derivation_path)
    WHERE seed_id IS NOT NULL;

-- The same seed (and passphrase) held twice would split one wallet's accounts.
CREATE UNIQUE INDEX idx_wallet_seeds_live_first_address ON wallet_seeds(org_id, first_address)
    WHERE archived_at IS NULL;
