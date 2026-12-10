//! Crypto wallets held in secretd and signed with on a delegate's behalf.
//!
//! - [`evm`]: secp256k1 keys, addresses, EIP-1559 transactions, EIP-191 messages.
//! - [`erc20`]: ERC-20 calls, decoded so grants can cap token amounts.
//! - [`hd`]: seed-phrase wallets, BIP-39 mnemonics and BIP-32/BIP-44 derivation.
//! - [`policy`]: who a grant is for (a Kith agent identity) and what it may sign.
//!
//! A wallet's key is sealed under the KEK at rest. It is opened only to sign, after
//! the grant's limits have been checked, and is never returned to a delegate.
pub mod erc20;
pub mod evm;
pub mod hd;
pub mod policy;

use anyhow::{bail, Result};

use crate::core::{crypto::seal_context, CryptoEngine};
use evm::{hex_encode, Address, EvmKey};
use hd::Seed;
use uuid::Uuid;

/// The chains a wallet can be for. Only EVM chains today.
pub const CHAIN_EVM: &str = "evm";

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

/// Seal a seed for storage: the mnemonic, and the passphrase if it has one.
pub fn seal_seed(crypto: &CryptoEngine, seed: &Seed) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let phrase = crypto.seal(seed.phrase().as_bytes())?;
    let passphrase = if seed.has_passphrase() {
        Some(crypto.seal(seed.passphrase().as_bytes())?)
    } else {
        None
    };
    Ok((phrase, passphrase))
}

/// Open a sealed seed and check it is this one: its first account
/// (`m/44'/60'/0'/0/0`) must be `first_address`, so a mnemonic or passphrase
/// moved from another seed's row is refused.
pub fn open_seed(
    crypto: &CryptoEngine,
    phrase_sealed: &[u8],
    passphrase_sealed: Option<&[u8]>,
    first_address: &str,
) -> Result<Seed> {
    let phrase = zeroize::Zeroizing::new(String::from_utf8(crypto.open(phrase_sealed)?)?);
    let passphrase = match passphrase_sealed {
        Some(b) => zeroize::Zeroizing::new(String::from_utf8(crypto.open(b)?)?),
        None => zeroize::Zeroizing::new(String::new()),
    };
    let seed = Seed::import(&phrase, &passphrase)?;
    let first = seed.derive(&hd::parse_path(&hd::evm_path(0))?)?;
    if first.address() != Address::parse(first_address)? {
        bail!("the sealed seed does not belong to this record");
    }
    Ok(seed)
}
