//! Ethereum (and EVM-chain) keys: addresses, EIP-1559 transactions, EIP-191 messages.
//!
//! The private key is a 32-byte secp256k1 scalar. Nothing here returns it: callers
//! get an address, a signed transaction or a signature.
use anyhow::{anyhow, bail, Result};
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};
use zeroize::Zeroizing;

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// A 20-byte account address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Address(pub [u8; 20]);

impl Address {
    pub fn from_key(key: &VerifyingKey) -> Self {
        let point = key.to_encoded_point(false);
        let hash = keccak256(&point.as_bytes()[1..]);
        let mut a = [0u8; 20];
        a.copy_from_slice(&hash[12..]);
        Self(a)
    }

    /// Parse `0x` + 40 hex digits. Mixed case must be a correct EIP-55 checksum, so a
    /// mistyped address is refused rather than sent funds.
    pub fn parse(s: &str) -> Result<Self> {
        let hex_part = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .ok_or_else(|| anyhow!("address must start with 0x: {s:?}"))?;
        if hex_part.len() != 40 {
            bail!("address must be 40 hex digits: {s:?}");
        }
        let bytes = hex_decode(hex_part).map_err(|_| anyhow!("address is not hex: {s:?}"))?;
        let mut a = [0u8; 20];
        a.copy_from_slice(&bytes);
        let addr = Self(a);
        let has_upper = hex_part.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = hex_part.bytes().any(|b| b.is_ascii_lowercase());
        if has_upper && has_lower && addr.checksummed()[2..] != *hex_part {
            bail!("address has a bad EIP-55 checksum: {s:?}");
        }
        Ok(addr)
    }

    /// EIP-55 mixed-case form.
    pub fn checksummed(&self) -> String {
        let lower = hex_encode(&self.0);
        let hash = keccak256(lower.as_bytes());
        let mut out = String::with_capacity(42);
        out.push_str("0x");
        for (i, c) in lower.chars().enumerate() {
            let nibble = (hash[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0x0f;
            out.push(if c.is_ascii_alphabetic() && nibble >= 8 {
                c.to_ascii_uppercase()
            } else {
                c
            });
        }
        out
    }
}

impl serde::Serialize for Address {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.checksummed())
    }
}

impl<'de> serde::Deserialize<'de> for Address {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Address::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.checksummed())
    }
}

pub fn hex_encode(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        bail!("odd number of hex digits");
    }
    let v = |c: u8| -> Result<u8> {
        Ok(match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => bail!("not a hex digit"),
        })
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| Ok((v(p[0])? << 4) | v(p[1])?))
        .collect()
}

/// `0x`-prefixed (or bare) hex to bytes.
pub fn hex_decode_0x(s: &str) -> Result<Vec<u8>> {
    hex_decode(s.strip_prefix("0x").unwrap_or(s))
}

// ── RLP ──────────────────────────────────────────────────────────────────────

fn rlp_len_prefix(len: usize, short: u8, long: u8, out: &mut Vec<u8>) {
    if len <= 55 {
        out.push(short + len as u8);
    } else {
        let be = (len as u64).to_be_bytes();
        let skip = be.iter().take_while(|b| **b == 0).count();
        out.push(long + (8 - skip) as u8);
        out.extend_from_slice(&be[skip..]);
    }
}

pub fn rlp_bytes(b: &[u8], out: &mut Vec<u8>) {
    if b.len() == 1 && b[0] < 0x80 {
        out.push(b[0]);
    } else {
        rlp_len_prefix(b.len(), 0x80, 0xb7, out);
        out.extend_from_slice(b);
    }
}

/// An unsigned integer: big-endian, no leading zeros, zero as the empty string.
pub fn rlp_uint(n: u128, out: &mut Vec<u8>) {
    let be = n.to_be_bytes();
    let skip = be.iter().take_while(|b| **b == 0).count();
    rlp_bytes(&be[skip..], out);
}

fn rlp_uint_bytes(b: &[u8], out: &mut Vec<u8>) {
    let skip = b.iter().take_while(|b| **b == 0).count();
    rlp_bytes(&b[skip..], out);
}

pub fn rlp_list(payload: &[u8], out: &mut Vec<u8>) {
    rlp_len_prefix(payload.len(), 0xc0, 0xf7, out);
    out.extend_from_slice(payload);
}

// ── Keys ─────────────────────────────────────────────────────────────────────

/// A wallet's private key, held only while signing. Zeroed on drop (by `k256`).
pub struct EvmKey(SigningKey);

impl EvmKey {
    pub fn generate() -> Self {
        Self(SigningKey::random(&mut rand::rngs::OsRng))
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != 32 {
            bail!("a secp256k1 private key is 32 bytes");
        }
        SigningKey::from_slice(b)
            .map(Self)
            .map_err(|_| anyhow!("not a valid secp256k1 private key"))
    }

    /// Parse a `0x`-prefixed or bare 64-digit hex key.
    pub fn from_hex(s: &str) -> Result<Self> {
        let s = s.trim();
        let b = Zeroizing::new(
            hex_decode(s.strip_prefix("0x").unwrap_or(s))
                .map_err(|_| anyhow!("private key must be 64 hex digits"))?,
        );
        Self::from_bytes(&b)
    }

    /// The raw scalar, for sealing at rest or the owner's export. Zeroed on drop.
    pub fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.to_bytes().to_vec())
    }

    pub fn address(&self) -> Address {
        Address::from_key(self.0.verifying_key())
    }

    pub fn verifying_key(&self) -> &VerifyingKey {
        self.0.verifying_key()
    }

    /// ECDSA over a 32-byte digest, `s` in the lower half, DER-encoded (Bitcoin and
    /// XRP Ledger signatures).
    pub fn sign_digest_der(&self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        let (r, s, _) = self.sign_digest(digest)?;
        let mut rs = [0u8; 64];
        rs[..32].copy_from_slice(&r);
        rs[32..].copy_from_slice(&s);
        Ok(Signature::from_slice(&rs)?.to_der().as_bytes().to_vec())
    }

    /// Sign a 32-byte digest: `(r, s, y_parity)` with `s` in the lower half (EIP-2).
    pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<([u8; 32], [u8; 32], u8)> {
        let (sig, recid): (Signature, RecoveryId) = self
            .0
            .sign_prehash_recoverable(digest)
            .map_err(|e| anyhow!("signing failed: {e}"))?;
        // k256 already returns low-s; normalise anyway and flip the parity with it.
        let (sig, recid) = match sig.normalize_s() {
            Some(n) => (n, RecoveryId::new(!recid.is_y_odd(), recid.is_x_reduced())),
            None => (sig, recid),
        };
        let bytes = sig.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&bytes[..32]);
        s.copy_from_slice(&bytes[32..]);
        Ok((r, s, recid.to_byte()))
    }

    /// EIP-1559 (type 2) transaction: the raw signed bytes and the transaction hash.
    pub fn sign_eip1559(&self, tx: &Eip1559Tx) -> Result<SignedTx> {
        let digest = keccak256(&tx.signing_payload());
        let (r, s, v) = self.sign_digest(&digest)?;
        let mut fields = tx.fields();
        rlp_uint(v as u128, &mut fields);
        rlp_uint_bytes(&r, &mut fields);
        rlp_uint_bytes(&s, &mut fields);
        let mut raw = vec![0x02];
        rlp_list(&fields, &mut raw);
        Ok(SignedTx {
            hash: keccak256(&raw),
            raw,
        })
    }

    /// EIP-191 `personal_sign`: 65 bytes `r || s || v`, `v` 27 or 28.
    pub fn sign_message(&self, message: &[u8]) -> Result<[u8; 65]> {
        let (r, s, v) = self.sign_digest(&eip191_hash(message))?;
        let mut out = [0u8; 65];
        out[..32].copy_from_slice(&r);
        out[32..64].copy_from_slice(&s);
        out[64] = 27 + v;
        Ok(out)
    }
}

/// `keccak256("\x19Ethereum Signed Message:\n" + len + message)`.
pub fn eip191_hash(message: &[u8]) -> [u8; 32] {
    let mut m = format!("\x19Ethereum Signed Message:\n{}", message.len()).into_bytes();
    m.extend_from_slice(message);
    keccak256(&m)
}

/// Recover the signer of a digest (tests and callers checking a signature).
pub fn recover(digest: &[u8; 32], r: &[u8], s: &[u8], y_parity: u8) -> Result<Address> {
    let mut rs = [0u8; 64];
    rs[..32].copy_from_slice(r);
    rs[32..].copy_from_slice(s);
    let sig = Signature::from_slice(&rs)?;
    let recid = RecoveryId::from_byte(y_parity).ok_or_else(|| anyhow!("bad recovery id"))?;
    let key = VerifyingKey::recover_from_prehash(digest, &sig, recid)?;
    Ok(Address::from_key(&key))
}

/// An EIP-1559 transaction with an empty access list. Contract creation (no `to`)
/// is not supported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Eip1559Tx {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: Address,
    pub value: u128,
    pub data: Vec<u8>,
}

impl Eip1559Tx {
    fn fields(&self) -> Vec<u8> {
        let mut f = Vec::new();
        rlp_uint(self.chain_id as u128, &mut f);
        rlp_uint(self.nonce as u128, &mut f);
        rlp_uint(self.max_priority_fee_per_gas, &mut f);
        rlp_uint(self.max_fee_per_gas, &mut f);
        rlp_uint(self.gas_limit as u128, &mut f);
        rlp_bytes(&self.to.0, &mut f);
        rlp_uint(self.value, &mut f);
        rlp_bytes(&self.data, &mut f);
        rlp_list(&[], &mut f); // access list
        f
    }

    /// `0x02 || rlp([chain_id, …, access_list])`, whose Keccak-256 is signed.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut out = vec![0x02];
        rlp_list(&self.fields(), &mut out);
        out
    }

    /// The most this transaction can take from the wallet: its value plus the
    /// largest fee it allows (`gas_limit * max_fee_per_gas`). `None` on overflow.
    pub fn max_cost(&self) -> Option<u128> {
        (self.gas_limit as u128)
            .checked_mul(self.max_fee_per_gas)?
            .checked_add(self.value)
    }
}

pub struct SignedTx {
    pub raw: Vec<u8>,
    pub hash: [u8; 32],
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The EIP-155 example key.
    const KEY: &str = "4646464646464646464646464646464646464646464646464646464646464646";

    #[test]
    fn address_of_a_known_key() {
        let k = EvmKey::from_hex(KEY).unwrap();
        assert_eq!(
            k.address().to_string(),
            "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F"
        );
    }

    #[test]
    fn eip55_checksums() {
        // From EIP-55.
        for a in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            assert_eq!(Address::parse(a).unwrap().to_string(), a);
        }
        // All lower or all upper case carries no checksum and is accepted.
        assert!(Address::parse("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").is_ok());
        // A wrong case is a typo.
        assert!(Address::parse("0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").is_err());
        assert!(Address::parse("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").is_err());
        assert!(Address::parse("0x5aaeb6053f3e94c9b9a09f33669435e7ef1bea").is_err());
    }

    #[test]
    fn rlp_encodings() {
        let enc = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut v = vec![];
            f(&mut v);
            v
        };
        assert_eq!(enc(&|o| rlp_uint(0, o)), [0x80]);
        assert_eq!(enc(&|o| rlp_uint(15, o)), [0x0f]);
        assert_eq!(enc(&|o| rlp_uint(1024, o)), [0x82, 0x04, 0x00]);
        assert_eq!(enc(&|o| rlp_bytes(b"dog", o)), [0x83, b'd', b'o', b'g']);
        let lorem = b"Lorem ipsum dolor sit amet, consectetur adipisicing elit";
        let e = enc(&|o| rlp_bytes(lorem, o));
        assert_eq!(&e[..2], [0xb8, 0x38]);
        assert_eq!(enc(&|o| rlp_list(&[], o)), [0xc0]);
    }

    fn tx() -> Eip1559Tx {
        Eip1559Tx {
            chain_id: 1,
            nonce: 7,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 30_000_000_000,
            gas_limit: 21_000,
            to: Address::parse("0x3535353535353535353535353535353535353535").unwrap(),
            value: 1_000_000_000_000_000_000,
            data: vec![],
        }
    }

    #[test]
    fn eip1559_signature_recovers_to_the_wallet() {
        let k = EvmKey::from_hex(KEY).unwrap();
        let t = tx();
        let signed = k.sign_eip1559(&t).unwrap();
        assert_eq!(signed.raw[0], 0x02);
        assert_eq!(signed.hash, keccak256(&signed.raw));
        // The tail of the list is y_parity, r (0xa0 + 32), s (0xa0 + 32).
        let n = signed.raw.len();
        let (r, s) = (&signed.raw[n - 65..n - 33], &signed.raw[n - 32..]);
        assert_eq!(signed.raw[n - 66], 0xa0);
        let v = signed.raw[n - 67];
        let v = if v == 0x80 { 0 } else { v };
        let digest = keccak256(&t.signing_payload());
        assert_eq!(recover(&digest, r, s, v).unwrap(), k.address());
        // Low s (EIP-2).
        assert!(s[0] < 0x80);
    }

    /// Known answers from an independent signer (Python `eth-account` 0.13).
    #[test]
    fn matches_an_independent_signer() {
        let k = EvmKey::from_hex(KEY).unwrap();
        let alice = Address::parse("0x3535353535353535353535353535353535353535").unwrap();
        let small = Eip1559Tx {
            chain_id: 8453,
            nonce: 3,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 10,
            gas_limit: 21_000,
            to: alice,
            value: 500_000,
            data: vec![],
        };
        let s = k.sign_eip1559(&small).unwrap();
        assert_eq!(
            hex_encode(&s.raw),
            "02f86782210503010a8252089435353535353535353535353535353535353535358307a12080c080a0\
             96ff9c273a597fe932591511ba85e21aa942239178af07d455180dcc41bf2ed0a009fcae2b408a6d6\
             46d015348aee1108f6949ecbaba05c934df985e4b1f20dd95"
        );
        assert_eq!(
            hex_encode(&s.hash),
            "6742840700f7beaffe154e71bbb2d8002870a063efc509a64f45484c88efb8d7"
        );
        // Calldata, and a list long enough for the long-form length prefix.
        let mut data = hex_decode("a9059cbb").unwrap();
        data.extend([0u8; 64]);
        let call = Eip1559Tx { data, ..tx() };
        assert_eq!(
            hex_encode(&k.sign_eip1559(&call).unwrap().raw),
            "02f8b80107843b9aca008506fc23ac00825208943535353535353535353535353535353535353535\
             880de0b6b3a7640000b844a9059cbb0000000000000000000000000000000000000000000000000000\
             0000000000000000000000000000000000000000000000000000000000000000000000000000c001a0\
             636045274b2bea70209d26365aba26c15b4b5303e6f8092ee4ccec88a3f05854a03124da128030fea8\
             b46d993eb3c0c19bd143c07b955dc665760e37e4e71c5356"
        );
        assert_eq!(
            hex_encode(&k.sign_message(b"hello").unwrap()),
            "f63c93dc642a4839770b35abf9cb304ac2f1b5463d9a9abd87546feaa0af992e659cf087c433e45c\
             45f6135cb819ab1922c6359dbb1b8c8d7a54141de2cd4beb1b"
        );
    }

    #[test]
    fn personal_sign_recovers_to_the_wallet() {
        let k = EvmKey::from_hex(KEY).unwrap();
        let sig = k.sign_message(b"hello").unwrap();
        assert!(sig[64] == 27 || sig[64] == 28);
        let a = recover(
            &eip191_hash(b"hello"),
            &sig[..32],
            &sig[32..64],
            sig[64] - 27,
        )
        .unwrap();
        assert_eq!(a, k.address());
    }

    #[test]
    fn max_cost_counts_fees() {
        let t = tx();
        assert_eq!(
            t.max_cost(),
            Some(1_000_000_000_000_000_000 + 21_000 * 30_000_000_000)
        );
        let huge = Eip1559Tx {
            max_fee_per_gas: u128::MAX,
            ..tx()
        };
        assert_eq!(huge.max_cost(), None);
    }

    #[test]
    fn keys_are_validated() {
        assert!(EvmKey::from_hex(&"00".repeat(32)).is_err());
        assert!(EvmKey::from_hex("1234").is_err());
        assert!(EvmKey::from_hex(&format!("0x{KEY}")).is_ok());
        let g = EvmKey::generate();
        let again = EvmKey::from_bytes(&g.secret_bytes()).unwrap();
        assert_eq!(g.address(), again.address());
    }
}
