//! Bitcoin: native SegWit (P2WPKH, BIP-84) wallets.
//!
//! A wallet's address is `bc1q…` (`tb1q…` on testnet), the hash of its compressed
//! public key. A delegate names the wallet's own UTXOs to spend and the outputs to
//! pay; secretd builds the transaction, signs every input (BIP-143, `SIGHASH_ALL`)
//! and returns it for the delegate to broadcast. Each input signature commits to
//! the amount it spends, so a delegate that misstates an input's amount gets a
//! transaction the network rejects, and the fee secretd counts is the real fee.
//!
//! Outputs to the wallet's own address are change. Everything else, and the fee,
//! counts against a grant.
use anyhow::{anyhow, bail, Result};
use bech32::{segwit, Fe32, Hrp};
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use super::chain::{hash160, sha256d, WalletKey};
use super::evm::{hex_decode, hex_encode};
use super::policy::parse_amount;

/// Bitcoin's supply cap, in satoshis: no amount can be larger.
pub const MAX_SATS: u64 = 21_000_000 * 100_000_000;
/// Most inputs, and most outputs, one transaction may have.
pub const MAX_IO: usize = 250;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Main,
    Test,
}

impl Network {
    fn hrp(self) -> Hrp {
        match self {
            Network::Main => bech32::hrp::BC,
            Network::Test => bech32::hrp::TB,
        }
    }
    fn p2pkh(self) -> u8 {
        match self {
            Network::Main => 0x00,
            Network::Test => 0x6f,
        }
    }
    fn p2sh(self) -> u8 {
        match self {
            Network::Main => 0x05,
            Network::Test => 0xc4,
        }
    }
    fn wif(self) -> u8 {
        match self {
            Network::Main => 0x80,
            Network::Test => 0xef,
        }
    }
}

/// The P2WPKH address of a compressed public key.
pub fn p2wpkh_address(pubkey: &[u8; 33], net: Network) -> String {
    segwit::encode(net.hrp(), segwit::VERSION_0, &hash160(pubkey))
        .expect("a 20-byte v0 program always encodes")
}

/// Wallet Import Format of a key, compressed.
pub fn wif_encode(secret: &[u8], net: Network) -> String {
    let mut b = Zeroizing::new(Vec::with_capacity(34));
    b.push(net.wif());
    b.extend_from_slice(secret);
    b.push(0x01);
    bs58::encode(&*b).with_check().into_string()
}

/// A WIF key for `net`. Only compressed keys: P2WPKH needs one.
pub fn wif_decode(s: &str, net: Network) -> Result<Zeroizing<Vec<u8>>> {
    let b = Zeroizing::new(
        bs58::decode(s)
            .with_check(None)
            .into_vec()
            .map_err(|_| anyhow!("not a recognized Bitcoin key (WIF or 64 hex digits)"))?,
    );
    if b.first() != Some(&net.wif()) {
        bail!("this WIF key is for another Bitcoin network");
    }
    match b.len() {
        34 if b[33] == 0x01 => Ok(Zeroizing::new(b[1..33].to_vec())),
        33 => bail!("this is an uncompressed WIF key: a SegWit wallet needs a compressed one"),
        _ => bail!("not a recognized Bitcoin key (WIF or 64 hex digits)"),
    }
}

/// An address a transaction can pay, and the output script that pays it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// Canonical form: Bech32 lower case, Base58 as encoded.
    pub address: String,
    pub script: Vec<u8>,
}

impl Destination {
    /// P2PKH (`1…`), P2SH (`3…`), P2WPKH and P2WSH (`bc1q…`) or P2TR (`bc1p…`)
    /// on `net`. Other SegWit versions are refused: an output to one is spendable
    /// by anyone until that version is defined.
    pub fn parse(s: &str, net: Network) -> Result<Self> {
        let s = s.trim();
        if let Ok((hrp, version, program)) = segwit::decode(s) {
            if hrp != net.hrp() {
                bail!("{s:?} is an address for another Bitcoin network");
            }
            let v = version.to_u8();
            match (v, program.len()) {
                (0, 20) | (0, 32) | (1, 32) => {}
                _ => bail!("{s:?}: only P2WPKH, P2WSH and P2TR SegWit addresses are accepted"),
            }
            let mut script = vec![if v == 0 { 0x00 } else { 0x50 + v }, program.len() as u8];
            script.extend_from_slice(&program);
            let address = segwit::encode(hrp, Fe32::try_from(v)?, &program)?;
            return Ok(Self { address, script });
        }
        let b = bs58::decode(s)
            .with_check(None)
            .into_vec()
            .map_err(|_| anyhow!("{s:?} is not a Bitcoin address"))?;
        if b.len() != 21 {
            bail!("{s:?} is not a Bitcoin address");
        }
        let hash = &b[1..];
        let script = if b[0] == net.p2pkh() {
            [&[0x76, 0xa9, 0x14][..], hash, &[0x88, 0xac]].concat()
        } else if b[0] == net.p2sh() {
            [&[0xa9, 0x14][..], hash, &[0x87]].concat()
        } else {
            bail!("{s:?} is not an address on this Bitcoin network");
        };
        Ok(Self {
            address: bs58::encode(&b).with_check().into_string(),
            script,
        })
    }

    /// Below this, an output is dust that nodes will not relay (Bitcoin Core's
    /// `GetDustThreshold` at the default 3 sat/vB dust relay fee).
    pub fn dust_limit(&self) -> u64 {
        match self.script.first() {
            Some(0x76) => 546,                            // P2PKH
            Some(0xa9) => 540,                            // P2SH
            Some(0x00) if self.script.len() == 22 => 294, // P2WPKH
            _ => 330,                                     // P2WSH, P2TR
        }
    }
}

fn varint(n: usize, out: &mut Vec<u8>) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        _ => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
    }
}

fn sats(v: &Value, what: &str) -> Result<u64> {
    let n = parse_amount(v).map_err(|e| anyhow!("{what}: {e}"))?;
    u64::try_from(n)
        .ok()
        .filter(|n| *n <= MAX_SATS)
        .ok_or_else(|| anyhow!("{what} is more bitcoin than exists"))
}

/// What a delegate asks to have signed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TxRequest {
    /// The wallet's UTXOs to spend, each with the amount it holds.
    pub inputs: Vec<InputRequest>,
    /// Who to pay. Include an output to the wallet's own address for change.
    pub outputs: Vec<OutputRequest>,
    #[serde(default)]
    pub locktime: Option<u32>,
    /// Signal opt-in replace-by-fee (BIP-125), so a stuck transaction can be
    /// bumped. Default true.
    #[serde(default)]
    pub replaceable: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputRequest {
    /// The transaction id, as block explorers show it.
    pub txid: String,
    pub vout: u32,
    /// Satoshis the output holds.
    pub amount: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputRequest {
    pub address: String,
    /// Satoshis.
    pub amount: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    /// Internal byte order (reversed from the displayed txid).
    pub txid: [u8; 32],
    pub vout: u32,
    pub amount: u64,
    pub sequence: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub to: Destination,
    pub amount: u64,
}

/// A version-2 transaction spending the wallet's P2WPKH outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedTx {
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub locktime: u32,
}

impl UnsignedTx {
    pub fn from_request(req: TxRequest, net: Network) -> Result<Self> {
        if req.inputs.is_empty() || req.outputs.is_empty() {
            bail!("a transaction needs at least one input and one output");
        }
        if req.inputs.len() > MAX_IO || req.outputs.len() > MAX_IO {
            bail!("a transaction may have at most {MAX_IO} inputs and {MAX_IO} outputs");
        }
        let sequence = if req.replaceable.unwrap_or(true) {
            0xffff_fffd
        } else {
            0xffff_ffff
        };
        let mut inputs: Vec<Input> = Vec::with_capacity(req.inputs.len());
        for (i, r) in req.inputs.iter().enumerate() {
            let mut txid: [u8; 32] = hex_decode(r.txid.trim())
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| anyhow!("input {i}: txid must be 64 hex digits"))?;
            txid.reverse();
            let amount = sats(&r.amount, &format!("input {i} amount"))?;
            if amount == 0 {
                bail!("input {i}: amount must be more than zero");
            }
            if inputs.iter().any(|x| x.txid == txid && x.vout == r.vout) {
                bail!("input {i} spends the same output as an earlier input");
            }
            inputs.push(Input {
                txid,
                vout: r.vout,
                amount,
                sequence,
            });
        }
        let mut outputs = Vec::with_capacity(req.outputs.len());
        for (i, r) in req.outputs.iter().enumerate() {
            let to = Destination::parse(&r.address, net).map_err(|e| anyhow!("output {i}: {e}"))?;
            let amount = sats(&r.amount, &format!("output {i} amount"))?;
            if amount < to.dust_limit() {
                bail!(
                    "output {i}: {amount} sat is dust; this address needs at least {}",
                    to.dust_limit()
                );
            }
            outputs.push(Output { to, amount });
        }
        let tx = Self {
            inputs,
            outputs,
            locktime: req.locktime.unwrap_or(0),
        };
        if tx.fee().is_none() {
            bail!("the outputs spend more than the inputs hold");
        }
        Ok(tx)
    }

    pub fn input_total(&self) -> u64 {
        self.inputs.iter().map(|i| i.amount).sum()
    }

    pub fn output_total(&self) -> u64 {
        self.outputs.iter().map(|o| o.amount).sum()
    }

    /// Inputs less outputs, or `None` if the outputs spend more.
    pub fn fee(&self) -> Option<u64> {
        self.input_total().checked_sub(self.output_total())
    }

    /// The outputs that do not return to `own` (the wallet's address).
    pub fn payments<'a>(&'a self, own: &'a str) -> impl Iterator<Item = &'a Output> + 'a {
        self.outputs.iter().filter(move |o| o.to.address != own)
    }

    fn write_outputs(&self, out: &mut Vec<u8>) {
        for o in &self.outputs {
            out.extend_from_slice(&o.amount.to_le_bytes());
            varint(o.to.script.len(), out);
            out.extend_from_slice(&o.to.script);
        }
    }

    /// BIP-143 signature hash of input `n` (P2WPKH, `SIGHASH_ALL`).
    pub fn sighash(&self, n: usize, pubkey_hash: &[u8; 20]) -> [u8; 32] {
        let mut prevouts = vec![];
        let mut sequences = vec![];
        for i in &self.inputs {
            prevouts.extend_from_slice(&i.txid);
            prevouts.extend_from_slice(&i.vout.to_le_bytes());
            sequences.extend_from_slice(&i.sequence.to_le_bytes());
        }
        let mut outs = vec![];
        self.write_outputs(&mut outs);
        let i = &self.inputs[n];
        let mut m = Vec::with_capacity(160);
        m.extend_from_slice(&2u32.to_le_bytes());
        m.extend_from_slice(&sha256d(&prevouts));
        m.extend_from_slice(&sha256d(&sequences));
        m.extend_from_slice(&i.txid);
        m.extend_from_slice(&i.vout.to_le_bytes());
        // scriptCode: the P2PKH script of the key.
        m.extend_from_slice(&[0x19, 0x76, 0xa9, 0x14]);
        m.extend_from_slice(pubkey_hash);
        m.extend_from_slice(&[0x88, 0xac]);
        m.extend_from_slice(&i.amount.to_le_bytes());
        m.extend_from_slice(&i.sequence.to_le_bytes());
        m.extend_from_slice(&sha256d(&outs));
        m.extend_from_slice(&self.locktime.to_le_bytes());
        m.extend_from_slice(&1u32.to_le_bytes()); // SIGHASH_ALL
        sha256d(&m)
    }

    /// Serialize, with witnesses if given.
    fn serialize(&self, witnesses: Option<&[Vec<Vec<u8>>]>) -> Vec<u8> {
        let mut out = vec![];
        out.extend_from_slice(&2u32.to_le_bytes());
        if witnesses.is_some() {
            out.extend_from_slice(&[0x00, 0x01]);
        }
        varint(self.inputs.len(), &mut out);
        for i in &self.inputs {
            out.extend_from_slice(&i.txid);
            out.extend_from_slice(&i.vout.to_le_bytes());
            out.push(0x00); // empty scriptSig
            out.extend_from_slice(&i.sequence.to_le_bytes());
        }
        varint(self.outputs.len(), &mut out);
        self.write_outputs(&mut out);
        if let Some(ws) = witnesses {
            for stack in ws {
                varint(stack.len(), &mut out);
                for item in stack {
                    varint(item.len(), &mut out);
                    out.extend_from_slice(item);
                }
            }
        }
        out.extend_from_slice(&self.locktime.to_le_bytes());
        out
    }

    /// Sign every input with `key`: the raw transaction and its txid.
    pub fn sign(&self, key: &WalletKey) -> Result<SignedTx> {
        let pubkey = key.compressed_pubkey()?;
        let pkh = hash160(&pubkey);
        let secp = key.secp()?;
        let mut witnesses = Vec::with_capacity(self.inputs.len());
        for n in 0..self.inputs.len() {
            let mut sig = secp.sign_digest_der(&self.sighash(n, &pkh))?;
            sig.push(0x01); // SIGHASH_ALL
            witnesses.push(vec![sig, pubkey.to_vec()]);
        }
        let mut txid = sha256d(&self.serialize(None));
        txid.reverse();
        Ok(SignedTx {
            raw: self.serialize(Some(&witnesses)),
            txid: hex_encode(&txid),
        })
    }
}

pub struct SignedTx {
    pub raw: Vec<u8>,
    /// As block explorers show it.
    pub txid: String,
}

/// A "Bitcoin Signed Message" signature (BIP-137, P2WPKH header), base64: what
/// Trezor, Sparrow and Electrum produce and verify for a `bc1q` address.
pub fn sign_message(key: &WalletKey, message: &[u8]) -> Result<String> {
    let mut m = vec![];
    let prefix = b"Bitcoin Signed Message:\n";
    varint(prefix.len(), &mut m);
    m.extend_from_slice(prefix);
    varint(message.len(), &mut m);
    m.extend_from_slice(message);
    let (r, s, recid) = key.secp()?.sign_digest(&sha256d(&m))?;
    let mut sig = Vec::with_capacity(65);
    sig.push(39 + recid); // 39..42: P2WPKH (BIP-137)
    sig.extend_from_slice(&r);
    sig.extend_from_slice(&s);
    use base64::Engine;
    Ok(base64::engine::general_purpose::STANDARD.encode(sig))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::chain::Curve;

    #[test]
    fn addresses_parse_to_scripts() {
        // BIP-173 / BIP-350 examples.
        let d = Destination::parse("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", Network::Main)
            .unwrap();
        assert_eq!(d.address, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        assert_eq!(
            hex_encode(&d.script),
            "0014751e76e8199196d454941c45d1b3a323f1433bd6"
        );
        assert_eq!(d.dust_limit(), 294);
        let t = Destination::parse(
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
            Network::Main,
        )
        .unwrap();
        assert_eq!(&hex_encode(&t.script)[..4], "5120");
        // P2PKH and P2SH (Base58).
        let p = Destination::parse("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", Network::Main).unwrap();
        assert_eq!(hex_encode(&p.script)[..6], *"76a914");
        let s = Destination::parse("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", Network::Main).unwrap();
        assert_eq!(hex_encode(&s.script)[..4], *"a914");
        // Wrong network, bad checksum, unknown witness version.
        assert!(
            Destination::parse("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", Network::Main)
                .is_err()
        );
        assert!(Destination::parse("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3", Network::Main).is_err());
        assert!(
            Destination::parse("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", Network::Main)
                .is_err()
        );
        assert!(Destination::parse("bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", Network::Main).is_err());
    }

    #[test]
    fn wif_round_trips() {
        let k = WalletKey::generate(Curve::Secp256k1);
        let w = wif_encode(&k.secret_bytes(), Network::Main);
        assert!(w.starts_with('K') || w.starts_with('L'));
        assert_eq!(*wif_decode(&w, Network::Main).unwrap(), *k.secret_bytes());
        assert!(wif_decode(&w, Network::Test).is_err());
        // An uncompressed WIF (the classic example key) is refused.
        let e = wif_decode(
            "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
            Network::Main,
        )
        .unwrap_err();
        assert!(e.to_string().contains("uncompressed"));
    }

    #[test]
    fn requests_are_checked() {
        let req =
            |v: Value| UnsignedTx::from_request(serde_json::from_value(v).unwrap(), Network::Main);
        let txid = "aa".repeat(32);
        let to = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        assert!(req(
            serde_json::json!({"inputs": [], "outputs": [{"address": to, "amount": 1000}]})
        )
        .is_err());
        // Outputs over inputs.
        assert!(req(
            serde_json::json!({"inputs": [{"txid": txid, "vout": 0, "amount": 1000}],
            "outputs": [{"address": to, "amount": 1001}]})
        )
        .is_err());
        // Dust.
        assert!(req(
            serde_json::json!({"inputs": [{"txid": txid, "vout": 0, "amount": 1000}],
            "outputs": [{"address": to, "amount": 293}]})
        )
        .is_err());
        // The same outpoint twice.
        assert!(req(
            serde_json::json!({"inputs": [{"txid": txid, "vout": 0, "amount": 1000},
            {"txid": txid, "vout": 0, "amount": 1000}],
            "outputs": [{"address": to, "amount": 500}]})
        )
        .is_err());
        let ok = req(
            serde_json::json!({"inputs": [{"txid": txid, "vout": 0, "amount": 1000}],
            "outputs": [{"address": to, "amount": 800}]}),
        )
        .unwrap();
        assert_eq!(ok.fee(), Some(200));
        assert_eq!(ok.inputs[0].sequence, 0xffff_fffd);
    }
}
