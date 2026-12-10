//! Crypto wallets held in secretd and signed with on a delegate's behalf.
//!
//! - [`evm`]: secp256k1 keys, addresses, EIP-1559 transactions, EIP-191 messages.
//! - [`hd`]: seed-phrase wallets, BIP-39 mnemonics and BIP-32/BIP-44 derivation.
//! - [`policy`]: who a grant is for (a Kith agent identity) and what it may sign.
//!
//! A wallet's key is sealed under the KEK at rest. It is opened only to sign, after
//! the grant's limits have been checked, and is never returned to a delegate.
pub mod evm;
pub mod hd;
pub mod policy;

use anyhow::{bail, Result};

use crate::core::CryptoEngine;
use evm::{Address, EvmKey};
use hd::Seed;

/// The chains a wallet can be for. Only EVM chains today.
pub const CHAIN_EVM: &str = "evm";

/// Seal a key for storage.
pub fn seal_key(crypto: &CryptoEngine, key: &EvmKey) -> Result<Vec<u8>> {
    crypto.seal(&key.secret_bytes())
}

/// Open a sealed key and check it is the wallet's: a sealed blob moved from another
/// wallet's row must not sign as this one.
pub fn open_key(crypto: &CryptoEngine, sealed: &[u8], address: &str) -> Result<EvmKey> {
    let bytes = zeroize::Zeroizing::new(crypto.open(sealed)?);
    let key = EvmKey::from_bytes(&bytes)?;
    if key.address() != Address::parse(address)? {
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
