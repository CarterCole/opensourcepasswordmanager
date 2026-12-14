//! BOLT 11 Lightning invoices: enough to know what paying one costs and who it
//! pays before secretd asks a wallet to pay it.
//!
//! An invoice is Bech32 without the 90-character limit: `ln` + network + optional
//! amount, then a 35-bit timestamp, tagged fields and a 65-byte recoverable
//! signature over `sha256(hrp || data)`. The payee is the `n` field when present
//! (and the signature must verify against it), or the key the signature recovers.
use anyhow::{anyhow, bail, Result};
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};

use super::chain::sha256;
use super::evm::hex_encode;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GEN: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];
/// Longest invoice accepted (characters).
pub const MAX_LEN: usize = 7089;

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    let mut chk: u32 = 1;
    for v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ v as u32;
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut v: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    v.push(0);
    v.extend(hrp.bytes().map(|b| b & 31));
    v
}

/// 5-bit groups to bytes, zero-padding the last byte.
fn to_bytes(groups: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(groups.len() * 5 / 8 + 1);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &g in groups {
        acc = (acc << 5) | g as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits > 0 {
        out.push((acc << (8 - bits)) as u8);
    }
    out
}

/// Bytes to 5-bit groups, zero-padding the last group.
fn to_groups(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 8 / 5 + 1);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

fn uint(groups: &[u8]) -> u64 {
    groups.iter().fold(0u64, |a, g| (a << 5) | *g as u64)
}

/// A decoded invoice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invoice {
    /// `bitcoin`, `testnet`, `signet` or `regtest`.
    pub network: &'static str,
    /// What it asks for, in millisatoshis. `None`: any amount (the payer names it).
    pub amount_msat: Option<u64>,
    pub timestamp: u64,
    /// Seconds after `timestamp` that it expires (default 3600).
    pub expiry: u64,
    pub payment_hash: [u8; 32],
    /// The payee node's compressed public key.
    pub payee: [u8; 33],
    pub description: Option<String>,
}

impl Invoice {
    pub fn payee_hex(&self) -> String {
        hex_encode(&self.payee)
    }

    pub fn payment_hash_hex(&self) -> String {
        hex_encode(&self.payment_hash)
    }

    pub fn expires_at(&self) -> u64 {
        self.timestamp.saturating_add(self.expiry)
    }
}

fn network_of(prefix: &str) -> Option<&'static str> {
    Some(match prefix {
        "bc" => "bitcoin",
        "tb" => "testnet",
        "tbs" => "signet",
        "bcrt" => "regtest",
        _ => return None,
    })
}

fn prefix_of(network: &str) -> Option<&'static str> {
    Some(match network {
        "bitcoin" => "bc",
        "testnet" => "tb",
        "signet" => "tbs",
        "regtest" => "bcrt",
        _ => return None,
    })
}

/// The amount in the human-readable part, in millisatoshis.
fn parse_amount(a: &str) -> Result<Option<u64>> {
    if a.is_empty() {
        return Ok(None);
    }
    let (digits, mult) = match a.as_bytes()[a.len() - 1] {
        b'm' | b'u' | b'n' | b'p' => (&a[..a.len() - 1], a.as_bytes()[a.len() - 1]),
        _ => (a, 0),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) || digits.starts_with('0') {
        bail!("invoice amount is malformed");
    }
    let n: u128 = digits
        .parse()
        .map_err(|_| anyhow!("invoice amount is too large"))?;
    // 1 BTC = 10^11 msat.
    let msat = match mult {
        0 => n.checked_mul(100_000_000_000),
        b'm' => n.checked_mul(100_000_000),
        b'u' => n.checked_mul(100_000),
        b'n' => n.checked_mul(100),
        _ => {
            if !n.is_multiple_of(10) {
                bail!("invoice amount is a fraction of a millisatoshi");
            }
            Some(n / 10)
        }
    };
    msat.and_then(|m| u64::try_from(m).ok())
        .map(Some)
        .ok_or_else(|| anyhow!("invoice amount is too large"))
}

/// Decode and check an invoice: checksum, signature and payee.
pub fn decode(invoice: &str) -> Result<Invoice> {
    let s = invoice.trim();
    let s = s
        .strip_prefix("lightning:")
        .or_else(|| s.strip_prefix("LIGHTNING:"))
        .unwrap_or(s);
    if s.len() > MAX_LEN {
        bail!("invoice is too long");
    }
    let lower = s.to_ascii_lowercase();
    if lower != s && s.to_ascii_uppercase() != s {
        bail!("invoice mixes upper and lower case");
    }
    let sep = lower
        .rfind('1')
        .ok_or_else(|| anyhow!("not a Lightning invoice"))?;
    let (hrp, data) = (&lower[..sep], &lower[sep + 1..]);
    let rest = hrp
        .strip_prefix("ln")
        .ok_or_else(|| anyhow!("not a Lightning invoice"))?;
    // The network is the longest known prefix; what follows is the amount.
    let (prefix, amount) = ["bcrt", "tbs", "bc", "tb"]
        .iter()
        .find_map(|p| rest.strip_prefix(p).map(|a| (*p, a)))
        .ok_or_else(|| anyhow!("invoice is for an unknown network"))?;
    let network = network_of(prefix).expect("listed");
    let amount_msat = parse_amount(amount)?;

    let groups: Vec<u8> = data
        .bytes()
        .map(|c| CHARSET.iter().position(|x| *x == c).map(|p| p as u8))
        .collect::<Option<_>>()
        .ok_or_else(|| anyhow!("invoice has a character Bech32 does not use"))?;
    // Timestamp (7), signature (104) and checksum (6) at least.
    if groups.len() < 7 + 104 + 6 {
        bail!("invoice is too short");
    }
    if polymod(hrp_expand(hrp).into_iter().chain(groups.iter().copied())) != 1 {
        bail!("invoice checksum is wrong");
    }
    let body = &groups[..groups.len() - 6];
    let (fields, sig) = body.split_at(body.len() - 104);
    let sig = to_bytes(sig);
    let timestamp = uint(&fields[..7]);

    let mut payment_hash = None;
    let mut payee_n: Option<[u8; 33]> = None;
    let mut description = None;
    let mut expiry = 3600;
    let mut i = 7;
    while i < fields.len() {
        if i + 3 > fields.len() {
            bail!("invoice field is truncated");
        }
        let (tag, len) = (fields[i], uint(&fields[i + 1..i + 3]) as usize);
        let value = fields
            .get(i + 3..i + 3 + len)
            .ok_or_else(|| anyhow!("invoice field is truncated"))?;
        match tag {
            // p: payment hash (52 groups = 32 bytes); others of the wrong length are skipped.
            1 if len == 52 && payment_hash.is_none() => {
                payment_hash = Some(to_bytes(value)[..32].try_into().expect("32 bytes"));
            }
            // n: payee node key (53 groups = 33 bytes).
            19 if len == 53 => payee_n = Some(to_bytes(value)[..33].try_into().expect("33 bytes")),
            // d: description.
            13 => description = String::from_utf8(to_bytes(value)[..len * 5 / 8].to_vec()).ok(),
            // x: expiry seconds.
            6 => expiry = uint(value),
            _ => {}
        }
        i += 3 + len;
    }
    let payment_hash = payment_hash.ok_or_else(|| anyhow!("invoice has no payment hash"))?;

    let mut signed = hrp.as_bytes().to_vec();
    signed.extend_from_slice(&to_bytes(fields));
    let digest = sha256(&signed);
    let rs =
        Signature::from_slice(&sig[..64]).map_err(|_| anyhow!("invoice signature is malformed"))?;
    let payee = match payee_n {
        Some(n) => {
            use k256::ecdsa::signature::hazmat::PrehashVerifier;
            let vk = VerifyingKey::from_sec1_bytes(&n)
                .map_err(|_| anyhow!("invoice payee key is invalid"))?;
            vk.verify_prehash(&digest, &rs)
                .map_err(|_| anyhow!("invoice signature does not match its payee"))?;
            n
        }
        None => {
            let recid = RecoveryId::from_byte(sig[64])
                .ok_or_else(|| anyhow!("invoice signature is malformed"))?;
            let vk = VerifyingKey::recover_from_prehash(&digest, &rs, recid)
                .map_err(|_| anyhow!("invoice signature does not recover a payee"))?;
            vk.to_encoded_point(true)
                .as_bytes()
                .try_into()
                .expect("33 bytes")
        }
    };
    Ok(Invoice {
        network,
        amount_msat,
        timestamp,
        expiry,
        payment_hash,
        payee,
        description,
    })
}

/// Make a signed invoice (for tests and test wallets). Amounts must be whole
/// satoshis' worth of millisatoshis, or any multiple of 100 msat.
#[doc(hidden)]
pub fn encode(
    key: &SigningKey,
    network: &str,
    amount_msat: Option<u64>,
    timestamp: u64,
    payment_hash: &[u8; 32],
    description: &str,
    expiry: Option<u64>,
) -> Result<String> {
    let prefix = prefix_of(network).ok_or_else(|| anyhow!("unknown network"))?;
    let amount = match amount_msat {
        None => String::new(),
        Some(m) if m % 100 == 0 => format!("{}n", m / 100),
        Some(m) => format!("{}p", m * 10),
    };
    let hrp = format!("ln{prefix}{amount}");
    let mut fields: Vec<u8> = (0..7)
        .rev()
        .map(|i| ((timestamp >> (5 * i)) & 31) as u8)
        .collect();
    let mut tagged = |tag: u8, groups: Vec<u8>| {
        fields.push(tag);
        fields.push((groups.len() >> 5) as u8);
        fields.push((groups.len() & 31) as u8);
        fields.extend(groups);
    };
    tagged(1, to_groups(payment_hash));
    tagged(16, to_groups(&[7u8; 32])); // payment secret
    tagged(13, to_groups(description.as_bytes()));
    if let Some(x) = expiry {
        let mut g = vec![];
        let mut x = x;
        loop {
            g.insert(0, (x & 31) as u8);
            x >>= 5;
            if x == 0 {
                break;
            }
        }
        tagged(6, g);
    }
    let mut signed = hrp.as_bytes().to_vec();
    signed.extend_from_slice(&to_bytes(&fields));
    let (sig, recid) = key.sign_prehash_recoverable(&sha256(&signed))?;
    let mut sig_bytes = sig.to_bytes().to_vec();
    sig_bytes.push(recid.to_byte());
    fields.extend(to_groups(&sig_bytes));
    let chk = polymod(
        hrp_expand(&hrp)
            .into_iter()
            .chain(fields.iter().copied())
            .chain([0; 6]),
    ) ^ 1;
    let mut out = format!("{hrp}1");
    for g in fields
        .iter()
        .copied()
        .chain((0..6).map(|i| ((chk >> (5 * (5 - i))) & 31) as u8))
    {
        out.push(CHARSET[g as usize] as char);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // From BOLT 11's examples (all signed by the same node key).
    const PAYEE: &str = "03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad";

    #[test]
    fn bolt11_examples() {
        // "Please make a donation of any amount using payment_hash 0001020304050607080900010203040506070809000102030405060708090102 to me @03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad"
        let any = decode("lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7mlcwspyetp5h2tztugp9lfyql").unwrap();
        assert_eq!(any.network, "bitcoin");
        assert_eq!(any.amount_msat, None);
        assert_eq!(any.payee_hex(), PAYEE);
        assert_eq!(
            any.payment_hash_hex(),
            "0001020304050607080900010203040506070809000102030405060708090102"
        );
        assert_eq!(
            any.description.as_deref(),
            Some("Please consider supporting this project")
        );
        assert_eq!(any.timestamp, 1496314658);
        // "Please send $3 for a cup of coffee to the same peer, within one minute"
        let coffee = decode("lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8j9vdx85fkpmdla2087ne0xh8nhedh8w27kyke0lp53ut353s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgpfna3rh").unwrap();
        assert_eq!(coffee.amount_msat, Some(250_000_000));
        assert_eq!(coffee.expiry, 60);
        assert_eq!(coffee.payee_hex(), PAYEE);
        // Upper case is the same invoice (QR codes); mixed case and a bad checksum are not.
        assert_eq!(decode(&any_upper()).unwrap(), any);
        assert!(decode("lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7mlcwspyetp5h2tztugp9lfyqm").is_err());
    }

    fn any_upper() -> String {
        "lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwvs8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6rt52cm9r9zqt8r2t7mlcwspyetp5h2tztugp9lfyql".to_uppercase()
    }

    #[test]
    fn amounts() {
        assert_eq!(parse_amount("").unwrap(), None);
        assert_eq!(parse_amount("1").unwrap(), Some(100_000_000_000));
        assert_eq!(parse_amount("2500u").unwrap(), Some(250_000_000));
        assert_eq!(parse_amount("20m").unwrap(), Some(2_000_000_000));
        assert_eq!(parse_amount("10p").unwrap(), Some(1));
        assert!(parse_amount("1p").is_err());
        assert!(parse_amount("01u").is_err());
        assert!(parse_amount("u").is_err());
    }

    #[test]
    fn encoded_invoices_decode() {
        let k = SigningKey::random(&mut rand::rngs::OsRng);
        let pk: [u8; 33] = k
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .try_into()
            .unwrap();
        for (net, amt) in [
            ("bitcoin", Some(150_000)),
            ("regtest", None),
            ("signet", Some(1234)),
        ] {
            let s = encode(&k, net, amt, 1_800_000_000, &[9; 32], "coffee", Some(600)).unwrap();
            let i = decode(&s).unwrap();
            assert_eq!(i.network, net);
            assert_eq!(i.amount_msat, amt);
            assert_eq!(i.payee, pk);
            assert_eq!(i.payment_hash, [9; 32]);
            assert_eq!(i.expires_at(), 1_800_000_600);
            assert_eq!(i.description.as_deref(), Some("coffee"));
        }
    }
}
