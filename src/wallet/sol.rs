//! Solana: ed25519 wallets, SOL transfers and off-chain messages.
//!
//! A delegate asks for a SOL transfer: recipient, lamports and a recent blockhash
//! (and optionally a priority fee). secretd builds the legacy transaction message
//! (an optional `ComputeBudget` pair and one `System` transfer), signs it, and
//! returns the wire transaction for the delegate to send. Nothing but SOL
//! transfers can be signed: no other program, no SPL tokens yet.
use anyhow::{anyhow, bail, Result};
use serde::Deserialize;
use serde_json::Value;

use super::chain::WalletKey;
use super::policy::parse_amount;

/// The fee per signature, in lamports.
pub const LAMPORTS_PER_SIGNATURE: u64 = 5000;
/// The most compute units a transaction may ask for.
pub const MAX_COMPUTE_UNITS: u32 = 1_400_000;
/// The compute-unit limit set when a priority fee is given without one: a SOL
/// transfer and the two `ComputeBudget` instructions use 450.
pub const DEFAULT_COMPUTE_UNITS: u32 = 1_000;
/// Largest message signed off-chain.
pub const MAX_MESSAGE: usize = 1232;

const COMPUTE_BUDGET: &str = "ComputeBudget111111111111111111111111111111";

/// A 32-byte account address (an ed25519 public key, or a program address).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pubkey(pub [u8; 32]);

impl Pubkey {
    pub fn parse(s: &str) -> Result<Self> {
        let b = bs58::decode(s.trim())
            .into_vec()
            .map_err(|_| anyhow!("{s:?} is not a Solana address (Base58)"))?;
        Ok(Self(b.try_into().map_err(|_| {
            anyhow!("{s:?} is not a Solana address (32 bytes)")
        })?))
    }
}

impl std::fmt::Display for Pubkey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&bs58::encode(self.0).into_string())
    }
}

fn compact_u16(n: usize, out: &mut Vec<u8>) {
    let mut n = n as u16;
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferRequest {
    pub to: String,
    pub lamports: Value,
    /// A recent blockhash (Base58), from `getLatestBlockhash`.
    pub recent_blockhash: String,
    /// Priority fee, in micro-lamports per compute unit.
    #[serde(default)]
    pub compute_unit_price: Option<Value>,
    /// Compute-unit limit; default 1000 when a priority fee is given.
    #[serde(default)]
    pub compute_unit_limit: Option<u32>,
}

/// A SOL transfer from the wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transfer {
    pub from: Pubkey,
    pub to: Pubkey,
    pub lamports: u64,
    pub blockhash: [u8; 32],
    /// `(micro-lamports per unit, unit limit)`.
    pub priority: Option<(u64, u32)>,
}

impl Transfer {
    pub fn from_request(req: TransferRequest, from: Pubkey) -> Result<Self> {
        let to = Pubkey::parse(&req.to)?;
        if to == from {
            bail!("a transfer to the wallet itself does nothing");
        }
        let lamports = u64::try_from(parse_amount(&req.lamports)?)
            .map_err(|_| anyhow!("lamports is out of range"))?;
        if lamports == 0 {
            bail!("lamports must be more than zero");
        }
        let blockhash = Pubkey::parse(&req.recent_blockhash)
            .map_err(|_| anyhow!("recent_blockhash must be a Base58 blockhash"))?
            .0;
        let price = req
            .compute_unit_price
            .as_ref()
            .map(|v| {
                u64::try_from(parse_amount(v)?)
                    .map_err(|_| anyhow!("compute_unit_price is out of range"))
            })
            .transpose()?;
        if req
            .compute_unit_limit
            .is_some_and(|l| l == 0 || l > MAX_COMPUTE_UNITS)
        {
            bail!("compute_unit_limit must be 1 to {MAX_COMPUTE_UNITS}");
        }
        let priority = match (price, req.compute_unit_limit) {
            (None, None) => None,
            (None, Some(_)) => bail!("compute_unit_limit goes with compute_unit_price"),
            (Some(p), l) => Some((p, l.unwrap_or(DEFAULT_COMPUTE_UNITS))),
        };
        let t = Self {
            from,
            to,
            lamports,
            blockhash,
            priority,
        };
        t.cost()
            .ok_or_else(|| anyhow!("the transfer's cost overflows"))?;
        Ok(t)
    }

    /// The fee: one signature, plus the priority fee rounded up.
    pub fn fee(&self) -> Option<u64> {
        let priority = match self.priority {
            None => 0,
            Some((price, limit)) => {
                let micro = (price as u128) * (limit as u128);
                u64::try_from(micro.div_ceil(1_000_000)).ok()?
            }
        };
        LAMPORTS_PER_SIGNATURE.checked_add(priority)
    }

    /// Lamports sent plus the fee.
    pub fn cost(&self) -> Option<u64> {
        self.lamports.checked_add(self.fee()?)
    }

    /// The legacy transaction message that is signed.
    pub fn message(&self) -> Vec<u8> {
        let system = Pubkey([0; 32]);
        let budget = Pubkey::parse(COMPUTE_BUDGET).expect("a valid program id");
        // Signer-writable, then writable, then read-only programs.
        let mut keys = vec![self.from, self.to, system];
        if self.priority.is_some() {
            keys.push(budget);
        }
        let mut m = vec![1, 0, (keys.len() - 2) as u8];
        compact_u16(keys.len(), &mut m);
        for k in &keys {
            m.extend_from_slice(&k.0);
        }
        m.extend_from_slice(&self.blockhash);

        let mut ixs: Vec<(u8, Vec<u8>, Vec<u8>)> = vec![];
        if let Some((price, limit)) = self.priority {
            let mut lim = vec![2];
            lim.extend_from_slice(&limit.to_le_bytes());
            ixs.push((3, vec![], lim));
            let mut pr = vec![3];
            pr.extend_from_slice(&price.to_le_bytes());
            ixs.push((3, vec![], pr));
        }
        let mut transfer = 2u32.to_le_bytes().to_vec();
        transfer.extend_from_slice(&self.lamports.to_le_bytes());
        ixs.push((2, vec![0, 1], transfer));

        compact_u16(ixs.len(), &mut m);
        for (program, accounts, data) in ixs {
            m.push(program);
            compact_u16(accounts.len(), &mut m);
            m.extend_from_slice(&accounts);
            compact_u16(data.len(), &mut m);
            m.extend_from_slice(&data);
        }
        m
    }

    /// The signed wire transaction and its signature (the transaction id).
    pub fn sign(&self, key: &WalletKey) -> Result<SignedTx> {
        use ed25519_dalek::Signer;
        let k = key.ed25519()?;
        if k.verifying_key().to_bytes() != self.from.0 {
            bail!("the key does not belong to this wallet");
        }
        let msg = self.message();
        let sig = k.sign(&msg).to_bytes();
        let mut raw = vec![];
        compact_u16(1, &mut raw);
        raw.extend_from_slice(&sig);
        raw.extend_from_slice(&msg);
        Ok(SignedTx {
            raw,
            signature: bs58::encode(sig).into_string(),
        })
    }
}

pub struct SignedTx {
    pub raw: Vec<u8>,
    /// Base58: the transaction id explorers show.
    pub signature: String,
}

/// Sign an off-chain message (as `signMessage` in Phantom and Solflare does): the
/// raw bytes. To keep a "message" from being a transaction in disguise, it must be
/// text that does not start with a control character. A transaction message
/// starts with its signature count, which can never be 32 or more (a transaction
/// fits in 1232 bytes), or with `0x80 | version` for a versioned one, which is not
/// where UTF-8 text starts.
pub fn sign_message(key: &WalletKey, message: &[u8]) -> Result<String> {
    use ed25519_dalek::Signer;
    check_message(message)?;
    Ok(bs58::encode(key.ed25519()?.sign(message).to_bytes()).into_string())
}

/// Whether `message` may be signed as an off-chain message (see [`sign_message`]).
pub fn check_message(message: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(message)
        .map_err(|_| anyhow!("a Solana message to sign must be UTF-8 text"))?;
    if text.is_empty() || message.len() > MAX_MESSAGE {
        bail!("a Solana message must be 1 to {MAX_MESSAGE} bytes");
    }
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        || text.starts_with(['\n', '\r', '\t'])
    {
        bail!("a Solana message must be text, without control characters at its start");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::chain::Curve;
    use serde_json::json;

    #[test]
    fn compact_u16_matches_the_spec() {
        for (n, want) in [
            (0usize, vec![0u8]),
            (0x7f, vec![0x7f]),
            (0x80, vec![0x80, 0x01]),
            (0x3fff, vec![0xff, 0x7f]),
            (0x4000, vec![0x80, 0x80, 0x01]),
        ] {
            let mut v = vec![];
            compact_u16(n, &mut v);
            assert_eq!(v, want, "{n}");
        }
    }

    #[test]
    fn transfers_cost_what_they_send_plus_fees() {
        let k = WalletKey::generate(Curve::Ed25519);
        let from = Pubkey(k.ed25519().unwrap().verifying_key().to_bytes());
        let to = Pubkey([7; 32]).to_string();
        let bh = Pubkey([9; 32]).to_string();
        let t = |v: Value| Transfer::from_request(serde_json::from_value(v).unwrap(), from);
        let plain = t(json!({"to": to, "lamports": 1_000_000, "recent_blockhash": bh})).unwrap();
        assert_eq!(plain.cost(), Some(1_005_000));
        let pri = t(json!({"to": to, "lamports": 1, "recent_blockhash": bh,
                           "compute_unit_price": 1500}))
        .unwrap();
        assert_eq!(pri.fee(), Some(5000 + 2)); // 1500 * 1000 / 1e6 = 1.5, rounded up
        assert!(t(json!({"to": from.to_string(), "lamports": 1, "recent_blockhash": bh})).is_err());
        assert!(t(json!({"to": to, "lamports": 0, "recent_blockhash": bh})).is_err());
        assert!(t(json!({"to": to, "lamports": 1, "recent_blockhash": bh,
                         "compute_unit_limit": 5}))
        .is_err());
        let signed = pri.sign(&k).unwrap();
        assert_eq!(signed.raw.len(), 1 + 64 + pri.message().len());
    }

    #[test]
    fn messages_must_be_text() {
        let k = WalletKey::generate(Curve::Ed25519);
        assert!(sign_message(&k, b"Sign in to example.com\nNonce: 1").is_ok());
        assert!(sign_message(&k, &[1, 0, 1, 3]).is_err());
        assert!(sign_message(&k, &[0x80, 1]).is_err());
        assert!(sign_message(&k, b"").is_err());
        assert!(sign_message(&k, b"\x01hi").is_err());
    }
}
