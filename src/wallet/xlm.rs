//! Stellar: ed25519 wallets, XLM payments and SEP-53 signed messages.
//!
//! A delegate asks for a payment of lumens (or, to an account that does not exist
//! yet, a `create_account`): destination, amount, the transaction's sequence
//! number, fee, network and optional memo. secretd builds the transaction, signs
//! it for that network, and returns the transaction envelope (base64 XDR) for the
//! delegate to submit. Only native XLM: no other assets, no other operations.
use anyhow::{anyhow, bail, Result};
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use super::chain::{sha256, WalletKey};
use super::policy::parse_amount;

const VERSION_ACCOUNT: u8 = 6 << 3; // 'G'
const VERSION_SEED: u8 = 18 << 3; // 'S'
/// The lowest fee per operation the network accepts, in stroops.
pub const MIN_FEE: u32 = 100;
/// Longest text memo (bytes).
pub const MAX_MEMO_TEXT: usize = 28;

// ── StrKey ───────────────────────────────────────────────────────────────────

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = B32.iter().position(|&x| x == c)? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    // Leftover bits must be zero padding, so every key has one spelling.
    if bits >= 5 || buf & ((1 << bits) - 1) != 0 {
        return None;
    }
    Some(out)
}

fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn strkey_encode(version: u8, payload: &[u8; 32]) -> String {
    let mut b = Zeroizing::new(Vec::with_capacity(35));
    b.push(version);
    b.extend_from_slice(payload);
    let crc = crc16_xmodem(&b);
    b.extend_from_slice(&crc.to_le_bytes());
    base32_encode(&b)
}

fn strkey_decode(version: u8, s: &str) -> Option<Zeroizing<[u8; 32]>> {
    let b = Zeroizing::new(base32_decode(s)?);
    if b.len() != 35 || b[0] != version {
        return None;
    }
    if crc16_xmodem(&b[..33]).to_le_bytes() != b[33..] {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&b[1..33]);
    Some(out)
}

/// The account id (`G…`) of a public key.
pub fn account_id(pubkey: &[u8; 32]) -> String {
    strkey_encode(VERSION_ACCOUNT, pubkey)
}

/// A `G…` account id. Muxed (`M…`) accounts are not accepted.
pub fn parse_account(s: &str) -> Result<[u8; 32]> {
    let s = s.trim();
    if s.starts_with('M') {
        bail!("{s:?} is a muxed account: give its G… account and a memo instead");
    }
    strkey_decode(VERSION_ACCOUNT, s)
        .map(|k| *k)
        .ok_or_else(|| anyhow!("{s:?} is not a Stellar account id (G…)"))
}

pub fn encode_secret_seed(secret: &[u8]) -> String {
    let mut b = Zeroizing::new([0u8; 32]);
    b.copy_from_slice(secret);
    strkey_encode(VERSION_SEED, &b)
}

pub fn decode_secret_seed(s: &str) -> Result<Zeroizing<[u8; 32]>> {
    strkey_decode(VERSION_SEED, s.trim())
        .ok_or_else(|| anyhow!("not a recognized Stellar key (S… secret seed or 64 hex digits)"))
}

// ── Transactions ─────────────────────────────────────────────────────────────

/// The network a transaction is signed for. A signature is valid on that
/// network only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Public,
    Testnet,
}

impl Network {
    pub const NAMES: [&'static str; 2] = ["public", "testnet"];

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "public" => Ok(Network::Public),
            "testnet" => Ok(Network::Testnet),
            _ => bail!(r#"network must be "public" or "testnet""#),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Network::Public => "public",
            Network::Testnet => "testnet",
        }
    }

    fn passphrase(self) -> &'static str {
        match self {
            Network::Public => "Public Global Stellar Network ; September 2015",
            Network::Testnet => "Test SDF Network ; September 2015",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub enum MemoRequest {
    Text(String),
    Id(Value),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentRequest {
    /// `public` or `testnet`.
    pub network: String,
    pub to: String,
    /// Stroops (1 XLM is 10,000,000).
    pub amount: Value,
    /// The transaction's sequence number: the account's current sequence plus one.
    pub sequence: Value,
    /// The fee in stroops, at least 100.
    pub fee: Value,
    /// Create the destination account, funding it with `amount`, instead of paying
    /// an existing one.
    #[serde(default)]
    pub create_account: bool,
    #[serde(default)]
    pub memo: Option<MemoRequest>,
    /// Unix time after which the transaction is invalid.
    #[serde(default)]
    pub valid_until: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Memo {
    None,
    Text(String),
    Id(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payment {
    pub network: Network,
    pub source: [u8; 32],
    pub destination: [u8; 32],
    pub amount: i64,
    pub sequence: i64,
    pub fee: u32,
    pub create_account: bool,
    pub memo: Memo,
    pub valid_until: Option<u64>,
}

fn xdr_i32(n: i32, out: &mut Vec<u8>) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn xdr_u32(n: u32, out: &mut Vec<u8>) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn xdr_i64(n: i64, out: &mut Vec<u8>) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn xdr_u64(n: u64, out: &mut Vec<u8>) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn xdr_var_opaque(b: &[u8], out: &mut Vec<u8>) {
    xdr_u32(b.len() as u32, out);
    out.extend_from_slice(b);
    out.resize(out.len() + (4 - b.len() % 4) % 4, 0);
}
/// An ed25519 `PublicKey` / `MuxedAccount` (type 0, then the key).
fn xdr_account(k: &[u8; 32], out: &mut Vec<u8>) {
    xdr_i32(0, out);
    out.extend_from_slice(k);
}

impl Payment {
    pub fn from_request(req: PaymentRequest, source: [u8; 32]) -> Result<Self> {
        let network = Network::parse(&req.network)?;
        let destination = parse_account(&req.to)?;
        if destination == source {
            bail!("a payment to the wallet itself does nothing");
        }
        let i64_of = |v: &Value, what: &str| -> Result<i64> {
            i64::try_from(parse_amount(v)?).map_err(|_| anyhow!("{what} is out of range"))
        };
        let amount = i64_of(&req.amount, "amount")?;
        if amount <= 0 {
            bail!("amount must be more than zero");
        }
        let sequence = i64_of(&req.sequence, "sequence")?;
        if sequence <= 0 {
            bail!("sequence must be more than zero");
        }
        let fee =
            u32::try_from(parse_amount(&req.fee)?).map_err(|_| anyhow!("fee is out of range"))?;
        if fee < MIN_FEE {
            bail!("fee must be at least {MIN_FEE} stroops");
        }
        let memo = match req.memo {
            None => Memo::None,
            Some(MemoRequest::Text(t)) => {
                if t.len() > MAX_MEMO_TEXT {
                    bail!("a text memo is at most {MAX_MEMO_TEXT} bytes");
                }
                Memo::Text(t)
            }
            Some(MemoRequest::Id(v)) => Memo::Id(
                u64::try_from(parse_amount(&v)?).map_err(|_| anyhow!("memo id is out of range"))?,
            ),
        };
        Ok(Self {
            network,
            source,
            destination,
            amount,
            sequence,
            fee,
            create_account: req.create_account,
            memo,
            valid_until: req.valid_until,
        })
    }

    /// What it costs the wallet: the amount and the fee.
    pub fn cost(&self) -> u128 {
        self.amount as u128 + self.fee as u128
    }

    /// The `Transaction` XDR.
    pub fn transaction_xdr(&self) -> Vec<u8> {
        let mut t = vec![];
        xdr_account(&self.source, &mut t);
        xdr_u32(self.fee, &mut t);
        xdr_i64(self.sequence, &mut t);
        match self.valid_until {
            None => xdr_i32(0, &mut t), // PRECOND_NONE
            Some(max) => {
                xdr_i32(1, &mut t); // PRECOND_TIME
                xdr_u64(0, &mut t);
                xdr_u64(max, &mut t);
            }
        }
        match &self.memo {
            Memo::None => xdr_i32(0, &mut t),
            Memo::Text(s) => {
                xdr_i32(1, &mut t);
                xdr_var_opaque(s.as_bytes(), &mut t);
            }
            Memo::Id(n) => {
                xdr_i32(2, &mut t);
                xdr_u64(*n, &mut t);
            }
        }
        xdr_u32(1, &mut t); // one operation
        xdr_u32(0, &mut t); // no operation source account
        if self.create_account {
            xdr_i32(0, &mut t); // CREATE_ACCOUNT
            xdr_account(&self.destination, &mut t);
            xdr_i64(self.amount, &mut t);
        } else {
            xdr_i32(1, &mut t); // PAYMENT
            xdr_account(&self.destination, &mut t);
            xdr_i32(0, &mut t); // ASSET_TYPE_NATIVE
            xdr_i64(self.amount, &mut t);
        }
        xdr_i32(0, &mut t); // ext
        t
    }

    /// The transaction hash: what is signed, and the id explorers show.
    pub fn hash(&self) -> [u8; 32] {
        let mut p = sha256(self.network.passphrase().as_bytes()).to_vec();
        xdr_i32(2, &mut p); // ENVELOPE_TYPE_TX
        p.extend_from_slice(&self.transaction_xdr());
        sha256(&p)
    }

    /// The signed `TransactionEnvelope`, base64 XDR, and the hash.
    pub fn sign(&self, key: &WalletKey) -> Result<SignedTx> {
        use ed25519_dalek::Signer;
        let k = key.ed25519()?;
        let public = k.verifying_key().to_bytes();
        if public != self.source {
            bail!("the key does not belong to this wallet");
        }
        let hash = self.hash();
        let sig = k.sign(&hash).to_bytes();
        let mut e = vec![];
        xdr_i32(2, &mut e); // ENVELOPE_TYPE_TX
        e.extend_from_slice(&self.transaction_xdr());
        xdr_u32(1, &mut e);
        e.extend_from_slice(&public[28..]); // signature hint
        xdr_var_opaque(&sig, &mut e);
        use base64::Engine;
        Ok(SignedTx {
            envelope_xdr: base64::engine::general_purpose::STANDARD.encode(e),
            hash: super::evm::hex_encode(&hash),
        })
    }
}

pub struct SignedTx {
    pub envelope_xdr: String,
    pub hash: String,
}

/// A SEP-53 signed message: ed25519 over
/// `sha256("Stellar Signed Message:\n" + message)`, base64. Freighter and the
/// Stellar SDKs verify these. The prefix keeps it from ever being a transaction.
pub fn sign_message(key: &WalletKey, message: &[u8]) -> Result<String> {
    use ed25519_dalek::Signer;
    let mut m = b"Stellar Signed Message:\n".to_vec();
    m.extend_from_slice(message);
    let sig = key.ed25519()?.sign(&sha256(&m)).to_bytes();
    use base64::Engine;
    Ok(base64::engine::general_purpose::STANDARD.encode(sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strkeys() {
        // The SEP-5 test vector (12 words, m/44'/148'/0').
        let g = "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6";
        let k = parse_account(g).unwrap();
        assert_eq!(account_id(&k), g);
        let s = "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN";
        let seed = decode_secret_seed(s).unwrap();
        assert_eq!(encode_secret_seed(&*seed), s);
        // Checksum, version and padding are all checked.
        assert!(parse_account(&g.replace("UJUJ6", "UJUJ7")).is_err());
        assert!(parse_account(s).is_err());
        assert!(decode_secret_seed(g).is_err());
        assert!(parse_account(
            "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAAJK"
        )
        .is_err());
    }

    #[test]
    fn base32_round_trips() {
        for n in 0u8..12 {
            let d: Vec<u8> = (0..n).map(|i: u8| i.wrapping_mul(37)).collect();
            assert_eq!(base32_decode(&base32_encode(&d)).unwrap(), d);
        }
        assert_eq!(crc16_xmodem(b"123456789"), 0x31c3);
    }
}
