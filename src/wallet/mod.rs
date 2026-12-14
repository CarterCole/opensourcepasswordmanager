//! Crypto wallets held in secretd and signed with on a delegate's behalf.
//!
//! - [`chain`]: the chains a wallet can be for, and keys on either curve.
//! - [`evm`]: secp256k1 keys, addresses, EIP-1559 transactions, EIP-191 messages.
//! - [`btc`]: Bitcoin P2WPKH (BIP-84) transactions and BIP-137 messages.
//! - [`sol`]: Solana SOL transfers and off-chain messages.
//! - [`xlm`]: Stellar XLM payments and SEP-53 messages.
//! - [`xrp`]: XRP Ledger XRP payments.
//! - [`native`]: one interface over the non-EVM chains, for the agent API.
//! - [`erc20`]: ERC-20 calls, decoded so grants can cap token amounts.
//! - [`hd`]: seed-phrase wallets, BIP-39 mnemonics and BIP-32/BIP-44 derivation.
//! - [`policy`]: who a grant is for (a Kith agent identity) and what it may sign.
//!
//! A wallet's key is sealed under the KEK at rest. It is opened only to sign, after
//! the grant's limits have been checked, and is never returned to a delegate.
pub mod bolt11;
pub mod btc;
pub mod chain;
pub mod erc20;
pub mod evm;
pub mod hd;
pub mod native;
pub mod nostr;
pub mod nwc;
pub mod policy;
pub mod sol;
pub mod xlm;
pub mod xrp;

use anyhow::{bail, Result};

use crate::core::{crypto::seal_context, CryptoEngine};
use chain::{Chain, WalletKey};
use evm::{hex_encode, Address, EvmKey};
use hd::Seed;
use uuid::Uuid;

/// The name of the EVM chain (see [`Chain`] for all of them).
pub const CHAIN_EVM: &str = "evm";

/// The Bitcoin networks a Lightning invoice can be for (BOLT 11 prefixes `lnbc`,
/// `lntb`, `lntbs`, `lnbcrt`).
pub const LIGHTNING_NETWORKS: [&str; 4] = ["bitcoin", "regtest", "signet", "testnet"];

/// What a wallet's sealed key is bound to: the organization, the wallet's row and
/// its address. A sealed key copied into another wallet's row, or a wallet row moved
/// to another organization, does not open. Built with the shared
/// [`seal_context`](crate::core::crypto::seal_context) helper; the organization and
/// address are fixed-length (a UUID and 20 bytes of hex), so joining them into the
/// label is unambiguous.
pub fn key_context(org_id: Uuid, wallet_id: Uuid, address: &Address) -> Vec<u8> {
    seal_context(
        &format!("wallets.key:{org_id}:{}", hex_encode(&address.0)),
        wallet_id,
    )
}

/// Seal a wallet's key for storage, bound to its record.
pub fn seal_key(
    crypto: &CryptoEngine,
    org_id: Uuid,
    wallet_id: Uuid,
    key: &EvmKey,
) -> Result<Vec<u8>> {
    crypto.seal_bound(
        &key.secret_bytes(),
        &key_context(org_id, wallet_id, &key.address()),
    )
}

/// Open a wallet's sealed key. It must have been sealed for this organization,
/// wallet and address, and must still be the key of that address.
pub fn open_key(
    crypto: &CryptoEngine,
    sealed: &[u8],
    org_id: Uuid,
    wallet_id: Uuid,
    address: &str,
) -> Result<EvmKey> {
    let address = Address::parse(address)?;
    let bytes = zeroize::Zeroizing::new(
        crypto.open_bound(sealed, &key_context(org_id, wallet_id, &address))?,
    );
    let key = EvmKey::from_bytes(&bytes)?;
    if key.address() != address {
        bail!("the sealed key does not belong to this wallet");
    }
    Ok(key)
}

/// What a wallet's sealed key is bound to, on any chain. For EVM this is
/// [`key_context`], unchanged, so keys sealed before other chains existed still
/// open. Other chains name the chain too, and their address in canonical form.
pub fn wallet_key_context(
    org_id: Uuid,
    wallet_id: Uuid,
    chain: Chain,
    address: &str,
) -> Result<Vec<u8>> {
    Ok(match chain {
        Chain::Evm => key_context(org_id, wallet_id, &Address::parse(address)?),
        _ => seal_context(
            &format!("wallets.key:{org_id}:{chain}:{address}"),
            wallet_id,
        ),
    })
}

/// Seal a key for a wallet on `chain`, bound to its record.
pub fn seal_wallet_key(
    crypto: &CryptoEngine,
    org_id: Uuid,
    wallet_id: Uuid,
    chain: Chain,
    key: &WalletKey,
) -> Result<Vec<u8>> {
    let address = key.address(chain)?;
    crypto.seal_bound(
        &key.secret_bytes(),
        &wallet_key_context(org_id, wallet_id, chain, &address)?,
    )
}

/// Open a wallet's sealed key on `chain`. It must have been sealed for this
/// organization, wallet and address, and must still be the key of that address.
pub fn open_wallet_key(
    crypto: &CryptoEngine,
    sealed: &[u8],
    org_id: Uuid,
    wallet_id: Uuid,
    chain: Chain,
    address: &str,
) -> Result<WalletKey> {
    let bytes = zeroize::Zeroizing::new(crypto.open_bound(
        sealed,
        &wallet_key_context(org_id, wallet_id, chain, address)?,
    )?);
    let key = WalletKey::from_secret(chain.curve(), &bytes)?;
    if key.address(chain)? != address {
        bail!("the sealed key does not belong to this wallet");
    }
    Ok(key)
}

/// Seal a Lightning wallet's Nostr Wallet Connect URI, bound to its record. The
/// wallet's address is the connection's client public key.
pub fn seal_nwc(
    crypto: &CryptoEngine,
    org_id: Uuid,
    wallet_id: Uuid,
    conn: &nwc::Connection,
) -> Result<Vec<u8>> {
    crypto.seal_bound(
        conn.to_uri().as_bytes(),
        &wallet_key_context(org_id, wallet_id, Chain::Lightning, &conn.client_pubkey())?,
    )
}

/// Open a Lightning wallet's sealed connection. It must have been sealed for
/// this organization, wallet and address, and its client key must still be the
/// address.
pub fn open_nwc(
    crypto: &CryptoEngine,
    sealed: &[u8],
    org_id: Uuid,
    wallet_id: Uuid,
    address: &str,
) -> Result<nwc::Connection> {
    let uri = zeroize::Zeroizing::new(String::from_utf8(crypto.open_bound(
        sealed,
        &wallet_key_context(org_id, wallet_id, Chain::Lightning, address)?,
    )?)?);
    let conn = nwc::Connection::parse(&uri)?;
    if conn.client_pubkey() != address {
        bail!("the sealed connection does not belong to this wallet");
    }
    Ok(conn)
}

/// Associated data for one sealed part of a seed (`mnemonic` or `passphrase`):
/// the organization, the seed row and the seed's first account address, so a
/// sealed mnemonic or passphrase copied into another seed's row, or another
/// organization's, fails to open.
pub fn seed_context(part: &str, org_id: Uuid, seed_id: Uuid, first_address: &Address) -> Vec<u8> {
    seal_context(
        &format!(
            "wallet_seeds.{part}:{org_id}:{}",
            hex_encode(&first_address.0)
        ),
        seed_id,
    )
}

/// The seed's first account (`m/44'/60'/0'/0/0`), which names it.
pub fn seed_first_address(seed: &Seed) -> Result<Address> {
    Ok(seed.derive(&hd::parse_path(&hd::evm_path(0))?)?.address())
}

/// Seal a seed for storage, bound to its record: the mnemonic, and the
/// passphrase if it has one.
pub fn seal_seed(
    crypto: &CryptoEngine,
    org_id: Uuid,
    seed_id: Uuid,
    seed: &Seed,
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let first = seed_first_address(seed)?;
    let phrase = crypto.seal_bound(
        seed.phrase().as_bytes(),
        &seed_context("mnemonic", org_id, seed_id, &first),
    )?;
    let passphrase = if seed.has_passphrase() {
        Some(crypto.seal_bound(
            seed.passphrase().as_bytes(),
            &seed_context("passphrase", org_id, seed_id, &first),
        )?)
    } else {
        None
    };
    Ok((phrase, passphrase))
}

/// Open a sealed seed. It must have been sealed for this organization and seed
/// row, and its first account (`m/44'/60'/0'/0/0`) must still be
/// `first_address`.
pub fn open_seed(
    crypto: &CryptoEngine,
    phrase_sealed: &[u8],
    passphrase_sealed: Option<&[u8]>,
    org_id: Uuid,
    seed_id: Uuid,
    first_address: &str,
) -> Result<Seed> {
    let first_address = Address::parse(first_address)?;
    let phrase = zeroize::Zeroizing::new(String::from_utf8(crypto.open_bound(
        phrase_sealed,
        &seed_context("mnemonic", org_id, seed_id, &first_address),
    )?)?);
    let passphrase = match passphrase_sealed {
        Some(b) => zeroize::Zeroizing::new(String::from_utf8(crypto.open_bound(
            b,
            &seed_context("passphrase", org_id, seed_id, &first_address),
        )?)?),
        None => zeroize::Zeroizing::new(String::new()),
    };
    let seed = Seed::import(&phrase, &passphrase)?;
    if seed_first_address(&seed)? != first_address {
        bail!("the sealed seed does not belong to this record");
    }
    Ok(seed)
}
