//! XRP Ledger: secp256k1 wallets and XRP payments.
//!
//! A wallet's address is a classic `r…` account. A delegate asks for a payment of
//! XRP: destination (and destination tag), drops, fee and the account's sequence
//! number. secretd builds the `Payment`, signs it, and returns the transaction
//! blob for the delegate to submit. Only XRP: no issued currencies, no paths, no
//! other transaction types. Signing messages is not offered: the XRP Ledger has no
//! standard for it.
use anyhow::{anyhow, bail, Result};
use k256::elliptic_curve::{ff::PrimeField, sec1::ToEncodedPoint};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use super::chain::WalletKey;
use super::evm::hex_encode;
use super::policy::parse_amount;

/// All the XRP there is, in drops: no amount can be larger.
pub const MAX_DROPS: u64 = 100_000_000_000 * 1_000_000;
/// The lowest fee a payment can have, in drops.
pub const MIN_FEE: u64 = 10;

fn alphabet() -> &'static bs58::Alphabet {
    bs58::Alphabet::RIPPLE
}

/// SHA-512, first half.
pub fn sha512_half(data: &[u8]) -> [u8; 32] {
    let h = Sha512::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[..32]);
    out
}

/// The classic address (`r…`) of an account id (the key's HASH160).
pub fn encode_account(id: &[u8; 20]) -> String {
    bs58::encode(id)
        .with_alphabet(alphabet())
        .with_check_version(0)
        .into_string()
}

/// A classic `r…` address. X-addresses are not accepted: give the classic
/// address and a destination tag.
pub fn parse_account(s: &str) -> Result<[u8; 20]> {
    let s = s.trim();
    if s.starts_with('X') || s.starts_with('T') {
        bail!("{s:?} is an X-address: give its r… address and a destination tag instead");
    }
    let b = bs58::decode(s)
        .with_alphabet(alphabet())
        .with_check(Some(0))
        .into_vec()
        .map_err(|_| anyhow!("{s:?} is not an XRP Ledger address (r…)"))?;
    b[1..]
        .try_into()
        .map_err(|_| anyhow!("{s:?} is not an XRP Ledger address (r…)"))
}

/// The account key of a secp256k1 family seed (`s…`, as `wallet_propose` and
/// most XRP wallets give it), derived as rippled does: account 0 of the seed's
/// root key.
pub fn family_seed_private_key(s: &str) -> Result<Zeroizing<[u8; 32]>> {
    let b = Zeroizing::new(
        bs58::decode(s.trim())
            .with_alphabet(alphabet())
            .with_check(None)
            .into_vec()
            .map_err(|_| anyhow!("not a recognized XRP key (s… family seed or 64 hex digits)"))?,
    );
    if b.len() == 19 && b[..3] == [0x01, 0xe1, 0x4b] {
        bail!("this is an ed25519 (sEd…) seed: only secp256k1 XRP accounts are supported");
    }
    if b.len() != 17 || b[0] != 0x21 {
        bail!("not a recognized XRP key (s… family seed or 64 hex digits)");
    }
    let entropy = &b[1..];
    // The first SHA-512-half of (bytes || counter) that is a valid scalar.
    let scalar = |prefix: &[u8], extra: Option<u32>| -> Result<k256::Scalar> {
        for i in 0u32..=u32::MAX {
            let mut m = Zeroizing::new(prefix.to_vec());
            if let Some(e) = extra {
                m.extend_from_slice(&e.to_be_bytes());
            }
            m.extend_from_slice(&i.to_be_bytes());
            let h = Zeroizing::new(sha512_half(&m));
            let k: Option<k256::Scalar> = k256::Scalar::from_repr((*h).into()).into();
            if let Some(k) = k.filter(|k| !bool::from(k.is_zero())) {
                return Ok(k);
            }
        }
        bail!("key derivation failed")
    };
    let root = scalar(entropy, None)?;
    let root_pub = (k256::ProjectivePoint::GENERATOR * root)
        .to_affine()
        .to_encoded_point(true);
    let inter = scalar(root_pub.as_bytes(), Some(0))?;
    let key = root + inter;
    if bool::from(key.is_zero()) {
        bail!("key derivation failed");
    }
    Ok(Zeroizing::new(key.to_repr().into()))
}

// ── Transactions ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentRequest {
    pub to: String,
    /// Drops (1 XRP is 1,000,000).
    pub amount: Value,
    /// Drops, at least 10.
    pub fee: Value,
    /// The account's next sequence number.
    pub sequence: u32,
    /// The last ledger the transaction may be included in.
    #[serde(default)]
    pub last_ledger_sequence: Option<u32>,
    /// Required by most exchanges.
    #[serde(default)]
    pub destination_tag: Option<u32>,
    /// Only for networks with an id above 1024 (sidechains).
    #[serde(default)]
    pub network_id: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payment {
    pub account: [u8; 20],
    pub destination: [u8; 20],
    pub amount: u64,
    pub fee: u64,
    pub sequence: u32,
    pub last_ledger_sequence: Option<u32>,
    pub destination_tag: Option<u32>,
    pub network_id: Option<u32>,
}

/// A field: its type and field codes, and its encoded value.
type Field = (u8, u8, Vec<u8>);

fn field_id(type_code: u8, field: u8, out: &mut Vec<u8>) {
    match (type_code < 16, field < 16) {
        (true, true) => out.push((type_code << 4) | field),
        (true, false) => out.extend_from_slice(&[type_code << 4, field]),
        (false, true) => out.extend_from_slice(&[field, type_code]),
        (false, false) => out.extend_from_slice(&[0, type_code, field]),
    }
}

fn vl(b: &[u8]) -> Vec<u8> {
    // Every value here is under 192 bytes, so its length is one byte.
    let mut out = vec![b.len() as u8];
    out.extend_from_slice(b);
    out
}

fn xrp_amount(drops: u64) -> Vec<u8> {
    (0x4000_0000_0000_0000u64 | drops).to_be_bytes().to_vec()
}

impl Payment {
    pub fn from_request(req: PaymentRequest, account: [u8; 20]) -> Result<Self> {
        let destination = parse_account(&req.to)?;
        if destination == account {
            bail!("a payment to the wallet itself is refused by the ledger");
        }
        let drops = |v: &Value, what: &str| -> Result<u64> {
            u64::try_from(parse_amount(v)?)
                .ok()
                .filter(|n| *n <= MAX_DROPS)
                .ok_or_else(|| anyhow!("{what} is more XRP than exists"))
        };
        let amount = drops(&req.amount, "amount")?;
        if amount == 0 {
            bail!("amount must be more than zero");
        }
        let fee = drops(&req.fee, "fee")?;
        if fee < MIN_FEE {
            bail!("fee must be at least {MIN_FEE} drops");
        }
        if req.network_id.is_some_and(|n| n <= 1024) {
            bail!("network_id is only for networks with an id above 1024; leave it out");
        }
        Ok(Self {
            account,
            destination,
            amount,
            fee,
            sequence: req.sequence,
            last_ledger_sequence: req.last_ledger_sequence,
            destination_tag: req.destination_tag,
            network_id: req.network_id,
        })
    }

    pub fn cost(&self) -> u128 {
        self.amount as u128 + self.fee as u128
    }

    fn fields(&self, pubkey: &[u8; 33], signature: Option<&[u8]>) -> Vec<Field> {
        let mut f: Vec<Field> = vec![
            (1, 2, 0u16.to_be_bytes().to_vec()), // TransactionType: Payment
            (2, 4, self.sequence.to_be_bytes().to_vec()),
            (6, 1, xrp_amount(self.amount)),
            (6, 8, xrp_amount(self.fee)),
            (7, 3, vl(pubkey)), // SigningPubKey
            (8, 1, vl(&self.account)),
            (8, 3, vl(&self.destination)),
        ];
        if let Some(n) = self.network_id {
            f.push((2, 1, n.to_be_bytes().to_vec()));
        }
        if let Some(t) = self.destination_tag {
            f.push((2, 14, t.to_be_bytes().to_vec()));
        }
        if let Some(l) = self.last_ledger_sequence {
            f.push((2, 27, l.to_be_bytes().to_vec()));
        }
        if let Some(s) = signature {
            f.push((7, 4, vl(s))); // TxnSignature
        }
        // Canonical order: by type code, then field code.
        f.sort_by_key(|(t, n, _)| (*t, *n));
        f
    }

    fn serialize(&self, pubkey: &[u8; 33], signature: Option<&[u8]>) -> Vec<u8> {
        let mut out = vec![];
        for (t, n, v) in self.fields(pubkey, signature) {
            field_id(t, n, &mut out);
            out.extend_from_slice(&v);
        }
        out
    }

    /// The signed transaction blob (upper-case hex, as `submit` takes it) and its
    /// hash.
    pub fn sign(&self, key: &WalletKey) -> Result<SignedTx> {
        let pubkey = key.compressed_pubkey()?;
        if super::chain::hash160(&pubkey) != self.account {
            bail!("the key does not belong to this wallet");
        }
        let mut signing = b"STX\0".to_vec();
        signing.extend_from_slice(&self.serialize(&pubkey, None));
        let sig = key.secp()?.sign_digest_der(&sha512_half(&signing))?;
        let blob = self.serialize(&pubkey, Some(&sig));
        let mut h = b"TXN\0".to_vec();
        h.extend_from_slice(&blob);
        Ok(SignedTx {
            tx_blob: hex_encode(&blob).to_uppercase(),
            hash: hex_encode(&sha512_half(&h)).to_uppercase(),
        })
    }
}

pub struct SignedTx {
    pub tx_blob: String,
    pub hash: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        // The genesis account.
        let a = parse_account("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
        assert_eq!(hex_encode(&a), "b5f762798a53d543a014caf8b297cff8f2f937e8");
        assert_eq!(encode_account(&a), "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh");
        assert!(parse_account("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTi").is_err());
        assert!(parse_account("X7AcgcsBL6XDcUb289X4mJ8djcdyKaB5hJDWMArnXr61cqZ").is_err());
    }

    #[test]
    fn genesis_family_seed() {
        // `wallet_propose masterpassphrase`: the genesis account's seed and key.
        let k = family_seed_private_key("snoPBrXtMeMyMHUVTgbuqAfg1SUTb").unwrap();
        assert_eq!(
            hex_encode(&*k).to_uppercase(),
            "1ACAAEDECE405B2A958212629E16F2EB46B153EEE94CDD350FDEFF52795525B7"
        );
        let key = WalletKey::from_secret(super::super::chain::Curve::Secp256k1, &*k).unwrap();
        assert_eq!(
            key.address(super::super::chain::Chain::Xrpl).unwrap(),
            "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
        );
    }

    #[test]
    fn field_ids() {
        let mut v = vec![];
        field_id(1, 2, &mut v);
        field_id(2, 27, &mut v);
        field_id(16, 1, &mut v);
        field_id(16, 16, &mut v);
        assert_eq!(v, [0x12, 0x20, 27, 1, 16, 0, 16, 16]);
    }
}
