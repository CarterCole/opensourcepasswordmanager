-- One live wallet per address in an organization.
--
-- A key imported as a plain wallet could also be held as an account derived from a
-- seed (or imported twice), leaving two live rows that sign with one key: each with
-- its own grants and caps, and one still signing after the other was archived.
-- Addresses are stored in EIP-55 form, so equal addresses compare equal.
CREATE UNIQUE INDEX idx_wallets_live_address ON wallets(org_id, address)
    WHERE archived_at IS NULL;
