//! The parts of Nostr that Nostr Wallet Connect needs: x-only keys, signed events
//! (NIP-01, BIP-340 Schnorr), and encrypted payloads (NIP-44 v2, and legacy
//! NIP-04 for wallet services that have not moved to NIP-44).
use anyhow::{anyhow, bail, Result};
use hmac::{Hmac, Mac};
use k256::schnorr::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::chain::sha256;
use super::evm::{hex_decode, hex_encode};

/// A Nostr secret key. Zeroed on drop (by `k256`).
#[derive(Clone)]
pub struct Keys(SigningKey);

impl Keys {
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        SigningKey::from_bytes(b)
            .map(Self)
            .map_err(|_| anyhow!("not a valid Nostr secret key"))
    }

    pub fn generate() -> Self {
        Self(SigningKey::random(&mut rand::rngs::OsRng))
    }

    /// The x-only public key, as Nostr writes it (64 hex digits).
    pub fn public_hex(&self) -> String {
        hex_encode(&self.0.verifying_key().to_bytes())
    }

    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes().into())
    }

    /// A signed event.
    pub fn sign_event(
        &self,
        created_at: u64,
        kind: u32,
        tags: Vec<Vec<String>>,
        content: String,
    ) -> Result<Event> {
        let pubkey = self.public_hex();
        let id = event_id(&pubkey, created_at, kind, &tags, &content);
        // BIP-340 over the id itself (not a hash of it), with fresh auxiliary randomness.
        let mut aux = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut aux);
        let sig = self
            .0
            .sign_raw(&id, &aux)
            .map_err(|_| anyhow!("signing failed"))?;
        Ok(Event {
            id: hex_encode(&id),
            pubkey,
            created_at,
            kind,
            tags,
            content,
            sig: hex_encode(&sig.to_bytes()),
        })
    }
}

/// A Nostr event (NIP-01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u32,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

/// `sha256` of the canonical `[0, pubkey, created_at, kind, tags, content]`.
pub fn event_id(
    pubkey: &str,
    created_at: u64,
    kind: u32,
    tags: &[Vec<String>],
    content: &str,
) -> [u8; 32] {
    let canonical = json!([0, pubkey, created_at, kind, tags, content]);
    sha256(canonical.to_string().as_bytes())
}

impl Event {
    /// Whether the id is the hash of the event and the signature is its author's.
    pub fn verify(&self) -> Result<()> {
        let id = event_id(
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &self.content,
        );
        if hex_encode(&id) != self.id {
            bail!("event id does not match its content");
        }
        let pk = VerifyingKey::from_bytes(&hex32(&self.pubkey)?)
            .map_err(|_| anyhow!("bad event pubkey"))?;
        let sig = k256::schnorr::Signature::try_from(&hex_decode(&self.sig)?[..])
            .map_err(|_| anyhow!("bad event signature"))?;
        pk.verify_raw(&id, &sig)
            .map_err(|_| anyhow!("event signature does not verify"))
    }

    /// The first value of tag `name`.
    pub fn tag(&self, name: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|t| t.first().map(String::as_str) == Some(name))
            .and_then(|t| t.get(1))
            .map(String::as_str)
    }

    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

pub fn hex32(s: &str) -> Result<[u8; 32]> {
    hex_decode(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow!("expected 64 hex digits"))
}

/// The ECDH shared x coordinate of our secret and their x-only public key.
fn shared_x(ours: &Keys, theirs: &str) -> Result<Zeroizing<[u8; 32]>> {
    // An x-only key is the point with even y (BIP-340).
    let mut sec1 = [0u8; 33];
    sec1[0] = 0x02;
    sec1[1..].copy_from_slice(&hex32(theirs)?);
    let pk = k256::PublicKey::from_sec1_bytes(&sec1).map_err(|_| anyhow!("bad public key"))?;
    let secret = k256::SecretKey::from_bytes(&(*ours.secret_bytes()).into())
        .map_err(|_| anyhow!("bad secret key"))?;
    let shared = k256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), pk.as_affine());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(shared.raw_secret_bytes());
    Ok(out)
}

// ── NIP-44 v2 ────────────────────────────────────────────────────────────────

pub mod nip44 {
    use super::*;
    use chacha20::cipher::{KeyIvInit, StreamCipher};

    const MIN_PLAINTEXT: usize = 1;
    const MAX_PLAINTEXT: usize = 65535;

    /// The long-term key between two parties: HKDF-extract over the shared x.
    pub fn conversation_key(ours: &Keys, theirs: &str) -> Result<Zeroizing<[u8; 32]>> {
        let x = shared_x(ours, theirs)?;
        let (prk, _) = hkdf::Hkdf::<Sha256>::extract(Some(b"nip44-v2"), &*x);
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&prk);
        Ok(out)
    }

    type MessageKeys = (
        Zeroizing<[u8; 32]>,
        Zeroizing<[u8; 12]>,
        Zeroizing<[u8; 32]>,
    );

    pub fn message_keys(conversation_key: &[u8; 32], nonce: &[u8; 32]) -> Result<MessageKeys> {
        let hk = hkdf::Hkdf::<Sha256>::from_prk(conversation_key)
            .map_err(|_| anyhow!("bad conversation key"))?;
        let mut okm = Zeroizing::new([0u8; 76]);
        hk.expand(nonce, &mut *okm)
            .map_err(|_| anyhow!("key expansion failed"))?;
        let mut key = Zeroizing::new([0u8; 32]);
        let mut iv = Zeroizing::new([0u8; 12]);
        let mut mac = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&okm[..32]);
        iv.copy_from_slice(&okm[32..44]);
        mac.copy_from_slice(&okm[44..]);
        Ok((key, iv, mac))
    }

    pub fn padded_len(n: usize) -> usize {
        if n <= 32 {
            return 32;
        }
        let next_power = 1usize << (usize::BITS - (n - 1).leading_zeros());
        let chunk = if next_power <= 256 {
            32
        } else {
            next_power / 8
        };
        chunk * ((n - 1) / chunk + 1)
    }

    fn hmac_aad(key: &[u8], message: &[u8], aad: &[u8; 32]) -> [u8; 32] {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
        m.update(aad);
        m.update(message);
        m.finalize().into_bytes().into()
    }

    pub fn encrypt_with_nonce(
        plaintext: &str,
        conversation_key: &[u8; 32],
        nonce: &[u8; 32],
    ) -> Result<String> {
        let p = plaintext.as_bytes();
        if p.len() < MIN_PLAINTEXT || p.len() > MAX_PLAINTEXT {
            bail!("a NIP-44 plaintext is 1 to 65535 bytes");
        }
        let (key, iv, mac_key) = message_keys(conversation_key, nonce)?;
        let mut buf = Vec::with_capacity(2 + padded_len(p.len()));
        buf.extend_from_slice(&(p.len() as u16).to_be_bytes());
        buf.extend_from_slice(p);
        buf.resize(2 + padded_len(p.len()), 0);
        chacha20::ChaCha20::new((&*key).into(), (&*iv).into()).apply_keystream(&mut buf);
        let mac = hmac_aad(&*mac_key, &buf, nonce);
        let mut out = vec![2u8];
        out.extend_from_slice(nonce);
        out.extend_from_slice(&buf);
        out.extend_from_slice(&mac);
        use base64::Engine;
        Ok(base64::engine::general_purpose::STANDARD.encode(out))
    }

    pub fn encrypt(plaintext: &str, conversation_key: &[u8; 32]) -> Result<String> {
        let mut nonce = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
        encrypt_with_nonce(plaintext, conversation_key, &nonce)
    }

    pub fn decrypt(payload: &str, conversation_key: &[u8; 32]) -> Result<String> {
        if payload.is_empty() || payload.starts_with('#') {
            bail!("unknown NIP-44 version");
        }
        if payload.len() < 132 || payload.len() > 87472 {
            bail!("invalid NIP-44 payload size");
        }
        use base64::Engine;
        let data = base64::engine::general_purpose::STANDARD
            .decode(payload)
            .map_err(|_| anyhow!("invalid NIP-44 base64"))?;
        if data.len() < 99 || data.len() > 65603 {
            bail!("invalid NIP-44 data size");
        }
        if data[0] != 2 {
            bail!("unknown NIP-44 version {}", data[0]);
        }
        let nonce: [u8; 32] = data[1..33].try_into().expect("32 bytes");
        let (ct, mac) = data[33..].split_at(data.len() - 65);
        let (key, iv, mac_key) = message_keys(conversation_key, &nonce)?;
        let want = hmac_aad(&*mac_key, ct, &nonce);
        use subtle::ConstantTimeEq;
        if !bool::from(want.ct_eq(mac)) {
            bail!("invalid NIP-44 MAC");
        }
        let mut buf = Zeroizing::new(ct.to_vec());
        chacha20::ChaCha20::new((&*key).into(), (&*iv).into()).apply_keystream(&mut buf);
        let n = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if n == 0 || buf.len() != 2 + padded_len(n) || 2 + n > buf.len() {
            bail!("invalid NIP-44 padding");
        }
        String::from_utf8(buf[2..2 + n].to_vec())
            .map_err(|_| anyhow!("NIP-44 plaintext is not UTF-8"))
    }
}

// ── NIP-04 (legacy) ──────────────────────────────────────────────────────────

pub mod nip04 {
    use super::*;
    use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};

    type Enc = cbc::Encryptor<aes::Aes256>;
    type Dec = cbc::Decryptor<aes::Aes256>;

    /// AES-256-CBC with the raw shared x as key: `base64(ct)?iv=base64(iv)`.
    pub fn encrypt(ours: &Keys, theirs: &str, plaintext: &str) -> Result<String> {
        let key = shared_x(ours, theirs)?;
        let mut iv = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut iv);
        let ct = Enc::new((&*key).into(), (&iv).into())
            .encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD;
        Ok(format!("{}?iv={}", b.encode(ct), b.encode(iv)))
    }

    pub fn decrypt(ours: &Keys, theirs: &str, payload: &str) -> Result<String> {
        let (ct, iv) = payload
            .split_once("?iv=")
            .ok_or_else(|| anyhow!("not a NIP-04 payload"))?;
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD;
        let ct = b.decode(ct).map_err(|_| anyhow!("bad NIP-04 ciphertext"))?;
        let iv: [u8; 16] = b
            .decode(iv)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| anyhow!("bad NIP-04 iv"))?;
        let key = shared_x(ours, theirs)?;
        let pt = Dec::new((&*key).into(), (&iv).into())
            .decrypt_padded_vec_mut::<Pkcs7>(&ct)
            .map_err(|_| anyhow!("NIP-04 decryption failed"))?;
        String::from_utf8(pt).map_err(|_| anyhow!("NIP-04 plaintext is not UTF-8"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/nostr/nip44.vectors.json"
        ))
        .unwrap()
    }

    #[test]
    fn nip44_conversation_keys() {
        let v = vectors();
        for c in v["v2"]["valid"]["get_conversation_key"].as_array().unwrap() {
            let k = Keys::from_bytes(&hex_decode(c["sec1"].as_str().unwrap()).unwrap()).unwrap();
            let ck = nip44::conversation_key(&k, c["pub2"].as_str().unwrap()).unwrap();
            assert_eq!(hex_encode(&*ck), c["conversation_key"].as_str().unwrap());
        }
        for c in v["v2"]["invalid"]["get_conversation_key"]
            .as_array()
            .unwrap()
        {
            let k = hex_decode(c["sec1"].as_str().unwrap()).unwrap();
            let r = Keys::from_bytes(&k)
                .and_then(|k| nip44::conversation_key(&k, c["pub2"].as_str().unwrap()));
            assert!(r.is_err(), "{c}");
        }
    }

    #[test]
    fn nip44_message_keys_and_padding() {
        let v = vectors();
        let mk = &v["v2"]["valid"]["get_message_keys"];
        let ck = hex32(mk["conversation_key"].as_str().unwrap()).unwrap();
        for k in mk["keys"].as_array().unwrap() {
            let (key, iv, mac) =
                nip44::message_keys(&ck, &hex32(k["nonce"].as_str().unwrap()).unwrap()).unwrap();
            assert_eq!(hex_encode(&*key), k["chacha_key"].as_str().unwrap());
            assert_eq!(hex_encode(&*iv), k["chacha_nonce"].as_str().unwrap());
            assert_eq!(hex_encode(&*mac), k["hmac_key"].as_str().unwrap());
        }
        for p in v["v2"]["valid"]["calc_padded_len"].as_array().unwrap() {
            let (n, want) = (p[0].as_u64().unwrap(), p[1].as_u64().unwrap());
            assert_eq!(nip44::padded_len(n as usize) as u64, want, "{n}");
        }
    }

    #[test]
    fn nip44_encrypts_and_decrypts() {
        let v = vectors();
        for c in v["v2"]["valid"]["encrypt_decrypt"].as_array().unwrap() {
            let s = |k: &str| c[k].as_str().unwrap();
            let sec1 = Keys::from_bytes(&hex_decode(s("sec1")).unwrap()).unwrap();
            let sec2 = Keys::from_bytes(&hex_decode(s("sec2")).unwrap()).unwrap();
            let ck = nip44::conversation_key(&sec1, &sec2.public_hex()).unwrap();
            assert_eq!(hex_encode(&*ck), s("conversation_key"));
            let payload =
                nip44::encrypt_with_nonce(s("plaintext"), &ck, &hex32(s("nonce")).unwrap())
                    .unwrap();
            assert_eq!(payload, s("payload"));
            let back = nip44::conversation_key(&sec2, &sec1.public_hex()).unwrap();
            assert_eq!(nip44::decrypt(&payload, &back).unwrap(), s("plaintext"));
        }
        for c in v["v2"]["invalid"]["decrypt"].as_array().unwrap() {
            let ck = hex32(c["conversation_key"].as_str().unwrap()).unwrap();
            assert!(
                nip44::decrypt(c["payload"].as_str().unwrap(), &ck).is_err(),
                "{}",
                c["note"]
            );
        }
        let ck = [1u8; 32];
        assert!(nip44::encrypt("", &ck).is_err());
        assert!(nip44::encrypt(&"x".repeat(65536), &ck).is_err());
    }

    #[test]
    fn nip04_round_trips() {
        let a = Keys::generate();
        let b = Keys::generate();
        let c = nip04::encrypt(&a, &b.public_hex(), "{\"method\":\"get_info\"}").unwrap();
        assert_eq!(
            nip04::decrypt(&b, &a.public_hex(), &c).unwrap(),
            "{\"method\":\"get_info\"}"
        );
        assert!(nip04::decrypt(&b, &Keys::generate().public_hex(), &c).is_err());
    }

    #[test]
    fn events_sign_and_verify() {
        let k = Keys::generate();
        let e = k
            .sign_event(
                1_700_000_000,
                23194,
                vec![vec!["p".into(), "ab".repeat(32)]],
                "hello \"world\"\n".into(),
            )
            .unwrap();
        e.verify().unwrap();
        assert_eq!(e.tag("p"), Some(&*"ab".repeat(32)));
        let mut bad = e.clone();
        bad.content.push('!');
        assert!(bad.verify().is_err());
    }
}
