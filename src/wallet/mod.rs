//! Crypto wallets held in secretd and signed with on a delegate's behalf.
//!
//! - [`evm`]: secp256k1 keys, addresses, EIP-1559 transactions, EIP-191 messages.
//! - [`erc20`]: ERC-20 calls, decoded so grants can cap token amounts.
//! - [`policy`]: who a grant is for (a Kith agent identity) and what it may sign.
//!
//! A wallet's key is sealed under the KEK at rest. It is opened only to sign, after
//! the grant's limits have been checked, and is never returned to a delegate.
pub mod erc20;
pub mod evm;
pub mod policy;

use anyhow::{bail, Result};

use crate::core::CryptoEngine;
use evm::{Address, EvmKey};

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
