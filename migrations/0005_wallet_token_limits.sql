-- ERC-20 calls signed under a grant, so per-token 24-hour caps can be summed.
--
-- A transaction to a token listed in a grant's limits.tokens is decoded before it
-- is signed; what it moves or approves is recorded here. Other rows leave these null.
ALTER TABLE wallet_signatures
    ADD COLUMN token_contract  TEXT,             -- EIP-55 form; with chain_id names the token
    ADD COLUMN token_function  TEXT,             -- 'transfer' | 'transferFrom' | 'approve' | ...
    ADD COLUMN token_to        TEXT,             -- recipient or spender
    ADD COLUMN token_amount    NUMERIC(78, 0);   -- what it counts against the token's caps

CREATE INDEX idx_wallet_signatures_grant_token
    ON wallet_signatures(grant_id, chain_id, token_contract, created_at)
    WHERE token_contract IS NOT NULL;
