-- Wallets on chains other than EVM: Bitcoin, Solana, Stellar and the XRP Ledger.
--
-- `wallets.chain` names the chain ('evm', 'bitcoin', 'bitcoin-testnet', 'solana',
-- 'stellar', 'xrpl') and `address` is in that chain's canonical form. Amounts in
-- `wallet_signatures` (value_wei, cost_wei) are in the wallet's chain's smallest
-- unit: wei, sat, lamport, stroop or drop.
--
-- One seed can now hold accounts on several chains. The same path on two chains
-- is two accounts (two addresses, and for ed25519 chains two keys), so a path is
-- unique per seed and chain.
DROP INDEX idx_wallets_seed_path;
CREATE UNIQUE INDEX idx_wallets_seed_path ON wallets(seed_id, chain, derivation_path)
    WHERE seed_id IS NOT NULL;
