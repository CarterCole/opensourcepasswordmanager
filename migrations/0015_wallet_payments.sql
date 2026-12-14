-- Lightning wallets: Nostr Wallet Connect connections that pay invoices.
--
-- A `lightning` wallet's `address` is the connection's client public key (hex)
-- and `key_sealed` holds its connection URI. Payments are recorded in
-- `wallet_signatures` with kind 'payment' before the wallet is asked to pay, so
-- the grant's 24-hour limit counts them even while they are in flight:
--   status 'pending'  the wallet is being asked;
--          'paid'     the wallet paid (fee holds the routing fee, in msat);
--          'unknown'  no answer in time: counted as paid.
-- A payment the wallet refused is deleted from the record (and audited).
-- Signatures keep status NULL.
ALTER TABLE wallet_signatures ADD COLUMN status TEXT;
ALTER TABLE wallet_signatures ADD COLUMN fee NUMERIC(78, 0);
