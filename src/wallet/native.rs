//! One interface over the chains other than EVM, for the agent API: parse what a
//! delegate asks to have signed, say what it spends, and sign it.
use anyhow::{bail, Result};
use serde_json::{json, Value};

use super::chain::{Chain, WalletKey};
use super::policy::NativeSpend;
use super::{btc, sol, xlm, xrp};

/// A transaction a delegate asked for, on a chain other than EVM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeTx {
    Bitcoin(btc::UnsignedTx),
    Solana(sol::Transfer),
    Stellar(xlm::Payment),
    Xrpl(xrp::Payment),
}

/// A signed transaction: what goes back to the delegate, and its id.
pub struct Signed {
    pub body: Value,
    pub hash: String,
}

impl NativeTx {
    /// Parse a request for the wallet at `own` (its canonical address).
    pub fn parse(chain: Chain, own: &str, body: Value) -> Result<Self> {
        Ok(match chain {
            Chain::Evm => bail!("an EVM transaction is not a native transaction"),
            Chain::Lightning => bail!("a Lightning payment is an invoice, not a transaction"),
            Chain::Bitcoin | Chain::BitcoinTestnet => {
                let net = if chain == Chain::Bitcoin {
                    btc::Network::Main
                } else {
                    btc::Network::Test
                };
                NativeTx::Bitcoin(btc::UnsignedTx::from_request(
                    serde_json::from_value(body)?,
                    net,
                )?)
            }
            Chain::Solana => NativeTx::Solana(sol::Transfer::from_request(
                serde_json::from_value(body)?,
                sol::Pubkey::parse(own)?,
            )?),
            Chain::Stellar => NativeTx::Stellar(xlm::Payment::from_request(
                serde_json::from_value(body)?,
                xlm::parse_account(own)?,
            )?),
            Chain::Xrpl => NativeTx::Xrpl(xrp::Payment::from_request(
                serde_json::from_value(body)?,
                xrp::parse_account(own)?,
            )?),
        })
    }

    /// What it spends, for the grant's limits. `own` is the wallet's address.
    pub fn spend(&self, own: &str) -> NativeSpend {
        match self {
            NativeTx::Bitcoin(t) => {
                let mut recipients: Vec<String> =
                    t.payments(own).map(|o| o.to.address.clone()).collect();
                recipients.dedup();
                let value: u128 = t.payments(own).map(|o| o.amount as u128).sum();
                NativeSpend {
                    network: None,
                    recipients,
                    value,
                    cost: value + t.fee().unwrap_or(u64::MAX) as u128,
                }
            }
            NativeTx::Solana(t) => NativeSpend {
                network: None,
                recipients: vec![t.to.to_string()],
                value: t.lamports as u128,
                cost: t.cost().map(u128::from).unwrap_or(u128::MAX),
            },
            NativeTx::Stellar(t) => NativeSpend {
                network: Some(t.network.as_str()),
                recipients: vec![xlm::account_id(&t.destination)],
                value: t.amount as u128,
                cost: t.cost(),
            },
            NativeTx::Xrpl(t) => NativeSpend {
                network: None,
                recipients: vec![xrp::encode_account(&t.destination)],
                value: t.amount as u128,
                cost: t.cost(),
            },
        }
    }

    pub fn sign(&self, key: &WalletKey) -> Result<Signed> {
        Ok(match self {
            NativeTx::Bitcoin(t) => {
                let s = t.sign(key)?;
                Signed {
                    body: json!({
                        "raw_transaction": super::evm::hex_encode(&s.raw),
                        "txid": s.txid,
                        "fee": t.fee().unwrap_or_default().to_string(),
                    }),
                    hash: s.txid,
                }
            }
            NativeTx::Solana(t) => {
                let s = t.sign(key)?;
                use base64::Engine;
                Signed {
                    body: json!({
                        "transaction": base64::engine::general_purpose::STANDARD.encode(&s.raw),
                        "signature": s.signature,
                        "fee": t.fee().unwrap_or_default().to_string(),
                    }),
                    hash: s.signature,
                }
            }
            NativeTx::Stellar(t) => {
                let s = t.sign(key)?;
                Signed {
                    body: json!({
                        "envelope_xdr": s.envelope_xdr,
                        "hash": s.hash,
                        "network": t.network.as_str(),
                        "fee": t.fee.to_string(),
                    }),
                    hash: s.hash,
                }
            }
            NativeTx::Xrpl(t) => {
                let s = t.sign(key)?;
                Signed {
                    body: json!({
                        "tx_blob": s.tx_blob,
                        "hash": s.hash,
                        "fee": t.fee.to_string(),
                    }),
                    hash: s.hash,
                }
            }
        })
    }
}

/// Whether `message` can be signed on `chain` at all, before any grant or key is
/// looked at.
pub fn check_message(chain: Chain, message: &[u8]) -> Result<()> {
    match chain {
        Chain::Solana => sol::check_message(message),
        _ => Ok(()),
    }
}

/// Sign a message as wallets on `chain` do. The signature's encoding is the
/// chain's usual one: base64 (Bitcoin, Stellar) or Base58 (Solana).
pub fn sign_message(chain: Chain, key: &WalletKey, message: &[u8]) -> Result<String> {
    match chain {
        Chain::Bitcoin | Chain::BitcoinTestnet => btc::sign_message(key, message),
        Chain::Solana => sol::sign_message(key, message),
        Chain::Stellar => xlm::sign_message(key, message),
        Chain::Xrpl => bail!("the XRP Ledger has no message-signing standard"),
        Chain::Evm => bail!("an EVM message is signed with EIP-191"),
        Chain::Lightning => bail!("a Lightning wallet does not sign messages"),
    }
}
