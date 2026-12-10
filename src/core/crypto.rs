//! Envelope encryption: AES-256-GCM per-secret DEK wrapped by a master KEK.
//!
//! `encrypted_dek` blob layout: [12-byte kek_nonce][AES-GCM(kek, dek)]
//! `encrypted_value` is raw AES-GCM ciphertext; nonce lives in the `nonce` column.
//!
//! Both are bound to the record they are stored in: the value's associated data
//! names its secret and version, and the wrapped DEK's names the same record and
//! the DEK row ([`SecretBinding`]). Ciphertext copied into another row, or a row
//! renamed to another secret's path, fails to decrypt instead of being served as
//! that record. Rows written before this (`aad_version` 0) carry no associated
//! data; [`LegacyPolicy`] decides whether they are read, and the upgrade pass in
//! [`crate::core::rebind`] re-encrypts them bound.

use crate::db::EncryptResult;
pub use crate::db::{SecretBinding, StoredValue, AAD_LEGACY, AAD_V1};
use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
    Aes256Gcm, Key, Nonce,
};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use uuid::Uuid;

/// Length of an AES-GCM nonce, in bytes.
const NONCE_LEN: usize = 12;

pub struct CryptoEngine {
    kek_id: Uuid,
    kek: [u8; 32],
    legacy: LegacyPolicy,
}

/// What to do with a value stored before ciphertext was bound to its record
/// (`aad_version` 0). Set with `SECRETD_LEGACY_CIPHERTEXT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyPolicy {
    /// Read legacy values, and re-encrypt them bound at startup (the default, so an
    /// upgrade, or a rolling one with older instances still writing, keeps working).
    Accept,
    /// Refuse to read legacy values, and do not re-encrypt them. Set this once every
    /// instance runs this version and one start has re-encrypted everything: a
    /// legacy row can then only be an old backup or tampering, and the old format
    /// cannot be used to move a value between records.
    Reject,
}

impl LegacyPolicy {
    fn from_env() -> Result<Self> {
        match std::env::var("SECRETD_LEGACY_CIPHERTEXT").as_deref() {
            Err(_) | Ok("") | Ok("accept") => Ok(Self::Accept),
            Ok("reject") => Ok(Self::Reject),
            Ok(other) => bail!("SECRETD_LEGACY_CIPHERTEXT must be accept or reject, not {other:?}"),
        }
    }
}

/// True for a key made of one repeated byte (the all-zero example, in particular).
fn is_placeholder_kek(key: &[u8]) -> bool {
    key.first().is_some_and(|b| *b == 0) && key.iter().all(|b| *b == key[0])
}

impl CryptoEngine {
    /// Load from environment: `SECRETD_KEK_ID` (UUID) and `SECRETD_KEK` (base64, 32 bytes).
    pub fn from_env() -> Result<Self> {
        let kek_id =
            Uuid::parse_str(&std::env::var("SECRETD_KEK_ID").context("SECRETD_KEK_ID not set")?)
                .context("invalid SECRETD_KEK_ID")?;

        let kek_bytes = B64
            .decode(std::env::var("SECRETD_KEK").context("SECRETD_KEK not set")?)
            .context("invalid base64 SECRETD_KEK")?;

        if kek_bytes.len() != 32 {
            bail!("SECRETD_KEK must decode to exactly 32 bytes");
        }
        // Compose files up to v0.2.2 shipped an all-zero key. It is public, so data
        // under it is not protected: refuse it like the other example secrets.
        if is_placeholder_kek(&kek_bytes) {
            let allowed = matches!(
                std::env::var("SECRETD_ALLOW_INSECURE_KEK").as_deref(),
                Ok("true") | Ok("1")
            );
            if !allowed {
                bail!(
                    "SECRETD_KEK is the all-zero example key, which is public — generate a real one \
                     with `openssl rand -base64 32`. If existing data was written under this key, \
                     set SECRETD_ALLOW_INSECURE_KEK=true to start anyway, read the secrets out, and \
                     store them again under a new key"
                );
            }
            tracing::error!(
                "SECRETD_KEK is the public all-zero example key (SECRETD_ALLOW_INSECURE_KEK is set): \
                 stored secrets are NOT protected. Move them to a real key."
            );
        }
        let mut kek = [0u8; 32];
        kek.copy_from_slice(&kek_bytes);
        Ok(Self {
            kek_id,
            kek,
            legacy: LegacyPolicy::from_env()?,
        })
    }

    /// Generate a random KEK and an id for it.
    pub fn generate_kek() -> (Uuid, [u8; 32]) {
        use rand::RngCore;
        let id = Uuid::new_v4();
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        (id, key)
    }

    pub fn kek_id(&self) -> Uuid {
        self.kek_id
    }

    /// Whether rows written before ciphertext was bound to its record are read.
    pub fn legacy_policy(&self) -> LegacyPolicy {
        self.legacy
    }

    /// Encrypt a secret version's value, bound to the record it is stored as.
    ///
    /// The value is encrypted under a fresh DEK with [`SecretBinding::value_aad`] as
    /// associated data, and the DEK is wrapped under the KEK with
    /// [`SecretBinding::dek_aad`], so neither the ciphertext nor its data key decrypts
    /// in any other row.
    pub fn encrypt(&self, plaintext: &[u8], binding: &SecretBinding) -> Result<EncryptResult> {
        let dek_id = Uuid::new_v4();
        self.encrypt_with(
            plaintext,
            dek_id,
            Some(&binding.value_aad()),
            Some(&binding.dek_aad(dek_id)),
        )
    }

    /// Encrypt in the format used before records were bound: no associated data.
    /// Only for tests of the upgrade path; nothing in the server writes it.
    #[doc(hidden)]
    pub fn encrypt_legacy(&self, plaintext: &[u8]) -> Result<EncryptResult> {
        self.encrypt_with(plaintext, Uuid::new_v4(), None, None)
    }

    fn encrypt_with(
        &self,
        plaintext: &[u8],
        dek_id: Uuid,
        value_aad: Option<&[u8]>,
        dek_aad: Option<&[u8]>,
    ) -> Result<EncryptResult> {
        // Fresh DEK
        let dek_raw = Aes256Gcm::generate_key(OsRng);
        let data_nonce = Aes256Gcm::generate_nonce(OsRng);
        let ciphertext = Aes256Gcm::new(&dek_raw)
            .encrypt(
                &data_nonce,
                Payload {
                    msg: plaintext,
                    aad: value_aad.unwrap_or_default(),
                },
            )
            .map_err(|e| anyhow::anyhow!("encrypt: {e}"))?;

        // Wrap DEK with KEK
        let kek_nonce = Aes256Gcm::generate_nonce(OsRng);
        let wrapped_dek = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.kek))
            .encrypt(
                &kek_nonce,
                Payload {
                    msg: dek_raw.as_slice(),
                    aad: dek_aad.unwrap_or_default(),
                },
            )
            .map_err(|e| anyhow::anyhow!("wrap dek: {e}"))?;

        // encrypted_dek blob = kek_nonce || wrapped_dek
        let mut encrypted_dek = kek_nonce.to_vec();
        encrypted_dek.extend_from_slice(&wrapped_dek);

        Ok(EncryptResult {
            ciphertext,
            nonce: data_nonce.to_vec(),
            dek_id,
            kek_version_id: self.kek_id,
            encrypted_dek,
            aad_version: if value_aad.is_some() {
                AAD_V1
            } else {
                AAD_LEGACY
            },
        })
    }

    /// Decrypt a stored secret version, checking that it belongs to `binding`.
    ///
    /// A row with `aad_version` [`AAD_V1`] must authenticate against `binding`; one
    /// that was moved from another record fails. A legacy row ([`AAD_LEGACY`]) is
    /// read without that check only under [`LegacyPolicy::Accept`].
    pub fn decrypt(&self, stored: &StoredValue<'_>, binding: &SecretBinding) -> Result<Vec<u8>> {
        match stored.aad_version {
            AAD_V1 => self.decrypt_with(
                stored.ciphertext,
                stored.nonce,
                stored.encrypted_dek,
                &binding.value_aad(),
                &binding.dek_aad(stored.dek_id),
            ),
            AAD_LEGACY => {
                if self.legacy == LegacyPolicy::Reject {
                    bail!(
                        "secret {} version {} is stored in the unbound legacy format, which                          SECRETD_LEGACY_CIPHERTEXT=reject refuses",
                        binding.secret_id,
                        binding.version_num
                    );
                }
                tracing::warn!(
                    secret_id = %binding.secret_id,
                    version = binding.version_num,
                    "read a secret version in the unbound legacy format; it is re-encrypted at the next start"
                );
                self.decrypt_legacy(stored.ciphertext, stored.nonce, stored.encrypted_dek)
            }
            v => bail!("unknown aad_version {v}"),
        }
    }

    /// Decrypt a value written before records were bound (no associated data).
    /// The upgrade pass uses it; reads go through [`decrypt`](Self::decrypt).
    pub fn decrypt_legacy(
        &self,
        ciphertext: &[u8],
        data_nonce: &[u8],
        encrypted_dek_blob: &[u8],
    ) -> Result<Vec<u8>> {
        self.decrypt_with(ciphertext, data_nonce, encrypted_dek_blob, &[], &[])
    }

    fn decrypt_with(
        &self,
        ciphertext: &[u8],
        data_nonce: &[u8],
        encrypted_dek_blob: &[u8],
        value_aad: &[u8],
        dek_aad: &[u8],
    ) -> Result<Vec<u8>> {
        // `Nonce::from_slice` and `Key::from_slice` panic on the wrong length, and these
        // bytes come from the database: a damaged row must be an error, not a crash.
        if encrypted_dek_blob.len() < NONCE_LEN {
            bail!("encrypted_dek_blob too short");
        }
        if data_nonce.len() != NONCE_LEN {
            bail!(
                "stored nonce is {} bytes, expected {NONCE_LEN}",
                data_nonce.len()
            );
        }
        let (kek_nonce_bytes, wrapped_dek) = encrypted_dek_blob.split_at(NONCE_LEN);

        let dek_bytes = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.kek))
            .decrypt(
                Nonce::from_slice(kek_nonce_bytes),
                Payload {
                    msg: wrapped_dek,
                    aad: dek_aad,
                },
            )
            .map_err(|_| {
                anyhow::anyhow!(
                    "failed to unwrap DEK — wrong key, corrupted data, or a key moved from another record"
                )
            })?;
        if dek_bytes.len() != 32 {
            bail!("unwrapped DEK is {} bytes, expected 32", dek_bytes.len());
        }

        Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&dek_bytes))
            .decrypt(
                Nonce::from_slice(data_nonce),
                Payload {
                    msg: ciphertext,
                    aad: value_aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("failed to decrypt value"))
    }

    /// Directly encrypt a small value under the KEK (no per-value DEK), bound to
    /// `context`, which names the record it is stored in (see [`seal_context`]).
    /// Returns a self-contained blob `[12-byte nonce][AES-256-GCM ciphertext]`,
    /// suitable for single-column storage of config-sized secrets such as a TOTP
    /// seed. [`open_bound`](Self::open_bound) with any other context fails.
    pub fn seal_bound(&self, plaintext: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let nonce = Aes256Gcm::generate_nonce(OsRng);
        let ciphertext = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.kek))
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: context,
                },
            )
            .map_err(|e| anyhow::anyhow!("seal: {e}"))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Inverse of [`seal_bound`](Self::seal_bound).
    pub fn open_bound(&self, blob: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        if blob.len() < NONCE_LEN {
            bail!("sealed blob too short");
        }
        let (nonce, ciphertext) = blob.split_at(NONCE_LEN);
        Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.kek))
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: context,
                },
            )
            .map_err(|_| {
                anyhow::anyhow!(
                    "failed to open sealed blob — wrong key, corrupted data, or a blob moved from another record"
                )
            })
    }

    /// Seal without a context: the format used before records were bound. Prefer
    /// [`seal_bound`](Self::seal_bound); kept for tests of the upgrade path.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.seal_bound(plaintext, &[])
    }

    /// Open a blob sealed without a context. See [`seal`](Self::seal).
    pub fn open(&self, blob: &[u8]) -> Result<Vec<u8>> {
        self.open_bound(blob, &[])
    }

    /// Open a sealed column whose format is given by `aad_version`, applying the
    /// legacy policy to unbound blobs. `what` names the record in errors and logs.
    pub fn open_versioned(
        &self,
        blob: &[u8],
        aad_version: i16,
        context: &[u8],
        what: &str,
    ) -> Result<Vec<u8>> {
        match aad_version {
            AAD_V1 => self.open_bound(blob, context),
            AAD_LEGACY => {
                if self.legacy == LegacyPolicy::Reject {
                    bail!("{what} is sealed in the unbound legacy format, which SECRETD_LEGACY_CIPHERTEXT=reject refuses");
                }
                tracing::warn!("{what} is sealed in the unbound legacy format; it is re-sealed at the next start");
                self.open(blob)
            }
            v => bail!("unknown aad_version {v}"),
        }
    }
}

/// Encode associated data: a domain label, then each field length-prefixed, so
/// that no two different field lists give the same bytes.
fn encode_aad(domain: &str, fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    for f in std::iter::once(domain.as_bytes()).chain(fields.iter().copied()) {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// The context a value sealed with [`CryptoEngine::seal_bound`] is bound to: a
/// label for the kind of value (such as `"users.totp_secret"`) and the id of the
/// row that holds it.
pub fn seal_context(kind: &str, row_id: Uuid) -> Vec<u8> {
    encode_aad("secretd/sealed/v1", &[kind.as_bytes(), row_id.as_bytes()])
}

impl SecretBinding {
    /// Associated data for a version's value: which secret (its id and its
    /// environment, path and name, none of which change) and which version.
    pub fn value_aad(&self) -> Vec<u8> {
        encode_aad(
            "secretd/secret-value/v1",
            &[
                self.environment_id.as_bytes(),
                self.path.as_bytes(),
                self.name.as_bytes(),
                self.secret_id.as_bytes(),
                &self.version_num.to_be_bytes(),
            ],
        )
    }

    /// Associated data for the wrapped DEK of that version: the same record, and
    /// the DEK row's own id.
    pub fn dek_aad(&self, dek_id: Uuid) -> Vec<u8> {
        encode_aad(
            "secretd/secret-dek/v1",
            &[
                dek_id.as_bytes(),
                self.environment_id.as_bytes(),
                self.path.as_bytes(),
                self.name.as_bytes(),
                self.secret_id.as_bytes(),
                &self.version_num.to_be_bytes(),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as B64, Engine};

    fn rec() -> SecretBinding {
        SecretBinding {
            environment_id: Uuid::from_u128(1),
            path: "/db/".into(),
            name: "password".into(),
            secret_id: Uuid::from_u128(2),
            version_num: 1,
        }
    }

    fn stored(ct: &EncryptResult) -> StoredValue<'_> {
        StoredValue {
            ciphertext: &ct.ciphertext,
            nonce: &ct.nonce,
            encrypted_dek: &ct.encrypted_dek,
            dek_id: ct.dek_id,
            aad_version: ct.aad_version,
        }
    }

    fn engine_with(legacy: LegacyPolicy) -> CryptoEngine {
        CryptoEngine {
            kek_id: Uuid::from_u128(99),
            kek: [42u8; 32],
            legacy,
        }
    }

    #[test]
    fn a_value_decrypts_only_as_its_own_record() {
        let e = test_engine();
        let ct = e.encrypt(b"hunter2", &rec()).unwrap();
        assert_eq!(ct.aad_version, AAD_V1);
        assert_eq!(e.decrypt(&stored(&ct), &rec()).unwrap(), b"hunter2");

        // Every field of the record is bound: change any one and it fails.
        let others = [
            SecretBinding {
                environment_id: Uuid::from_u128(7),
                ..rec()
            },
            SecretBinding {
                path: "/other/".into(),
                ..rec()
            },
            SecretBinding {
                name: "other".into(),
                ..rec()
            },
            SecretBinding {
                secret_id: Uuid::from_u128(7),
                ..rec()
            },
            SecretBinding {
                version_num: 2,
                ..rec()
            },
            // Field boundaries are encoded: moving a byte between path and name differs.
            SecretBinding {
                path: "/db/p".into(),
                name: "assword".into(),
                ..rec()
            },
        ];
        for other in others {
            assert!(e.decrypt(&stored(&ct), &other).is_err(), "{other:?}");
        }
        // The DEK is bound to its own row id too.
        let moved_dek = StoredValue {
            dek_id: Uuid::from_u128(7),
            ..stored(&ct)
        };
        assert!(e.decrypt(&moved_dek, &rec()).is_err());
        // And a bound row relabelled as legacy does not open without its AAD.
        let downgraded = StoredValue {
            aad_version: AAD_LEGACY,
            ..stored(&ct)
        };
        assert!(e.decrypt(&downgraded, &rec()).is_err());
    }

    #[test]
    fn swapping_values_between_records_fails() {
        let e = test_engine();
        let a = rec();
        let b = SecretBinding {
            name: "api-key".into(),
            secret_id: Uuid::from_u128(3),
            ..rec()
        };
        let ct_b = e.encrypt(b"b's secret", &b).unwrap();
        // B's ciphertext and DEK, copied wholesale into A's row.
        assert!(e.decrypt(&stored(&ct_b), &a).is_err());
    }

    #[test]
    fn legacy_rows_follow_the_policy() {
        let accept = engine_with(LegacyPolicy::Accept);
        let ct = accept.encrypt_legacy(b"old").unwrap();
        assert_eq!(ct.aad_version, AAD_LEGACY);
        assert_eq!(accept.decrypt(&stored(&ct), &rec()).unwrap(), b"old");
        let reject = engine_with(LegacyPolicy::Reject);
        assert!(reject.decrypt(&stored(&ct), &rec()).is_err());
        // The upgrade pass can still read it explicitly.
        assert_eq!(
            reject
                .decrypt_legacy(&ct.ciphertext, &ct.nonce, &ct.encrypted_dek)
                .unwrap(),
            b"old"
        );
        // An unknown format is an error, not a guess.
        let future = StoredValue {
            aad_version: 9,
            ..stored(&ct)
        };
        assert!(accept.decrypt(&future, &rec()).is_err());
    }

    #[test]
    fn sealed_values_are_bound_to_their_context() {
        let e = test_engine();
        let alice = seal_context("users.totp_secret", Uuid::from_u128(1));
        let bob = seal_context("users.totp_secret", Uuid::from_u128(2));
        let blob = e.seal_bound(b"seed", &alice).unwrap();
        assert_eq!(e.open_bound(&blob, &alice).unwrap(), b"seed");
        assert!(e.open_bound(&blob, &bob).is_err());
        assert!(e.open(&blob).is_err());
        assert!(e.open_versioned(&blob, AAD_V1, &bob, "bob").is_err());
        assert_eq!(
            e.open_versioned(&blob, AAD_V1, &alice, "alice").unwrap(),
            b"seed"
        );
        let legacy = e.seal(b"seed").unwrap();
        assert_eq!(
            e.open_versioned(&legacy, AAD_LEGACY, &alice, "alice")
                .unwrap(),
            b"seed"
        );
        assert!(engine_with(LegacyPolicy::Reject)
            .open_versioned(&legacy, AAD_LEGACY, &alice, "alice")
            .is_err());
    }

    fn test_engine() -> CryptoEngine {
        std::env::set_var("SECRETD_KEK_ID", "00000000-0000-0000-0000-000000000099");
        std::env::set_var("SECRETD_KEK", B64.encode([42u8; 32]));
        CryptoEngine::from_env().unwrap()
    }

    #[test]
    fn the_all_zero_example_key_is_recognised() {
        assert!(is_placeholder_kek(&[0u8; 32]));
        assert!(!is_placeholder_kek(&[42u8; 32]));
        let mut one_bit = [0u8; 32];
        one_bit[31] = 1;
        assert!(!is_placeholder_kek(&one_bit));
    }

    #[test]
    fn roundtrip_short() {
        let e = test_engine();
        let ct = e.encrypt(b"hello world", &rec()).unwrap();
        let pt = e.decrypt(&stored(&ct), &rec()).unwrap();
        assert_eq!(pt, b"hello world");
    }

    #[test]
    fn roundtrip_empty() {
        let e = test_engine();
        let ct = e.encrypt(b"", &rec()).unwrap();
        let pt = e.decrypt(&stored(&ct), &rec()).unwrap();
        assert_eq!(pt, b"");
    }

    #[test]
    fn roundtrip_large() {
        let e = test_engine();
        let plaintext = vec![0xABu8; 1024 * 1024]; // 1 MB
        let ct = e.encrypt(&plaintext, &rec()).unwrap();
        let pt = e.decrypt(&stored(&ct), &rec()).unwrap();
        assert_eq!(pt, plaintext);
    }

    #[test]
    fn different_plaintext_gives_different_ciphertext() {
        let e = test_engine();
        let ct1 = e.encrypt(b"hello world", &rec()).unwrap();
        let ct2 = e.encrypt(b"hello world", &rec()).unwrap();
        // Each encryption uses a fresh nonce, so ciphertexts must differ
        assert_ne!(ct1.ciphertext, ct2.ciphertext);
        assert_ne!(ct1.nonce, ct2.nonce);
    }

    #[test]
    fn tampered_ciphertext_fails_decrypt() {
        let e = test_engine();
        let ct = e.encrypt(b"hello world", &rec()).unwrap();
        let mut tampered = ct.ciphertext.clone();
        tampered[0] ^= 0xFF; // flip bits in the first byte
        let result = e.decrypt(
            &StoredValue {
                ciphertext: &tampered,
                ..stored(&ct)
            },
            &rec(),
        );
        assert!(
            result.is_err(),
            "tampered ciphertext should fail to decrypt"
        );
    }

    #[test]
    fn damaged_lengths_are_errors_not_panics() {
        let e = test_engine();
        let ct = e.encrypt(b"hello", &rec()).unwrap();
        let s = stored(&ct);
        assert!(e
            .decrypt(
                &StoredValue {
                    nonce: &ct.nonce[..11],
                    ..s
                },
                &rec()
            )
            .is_err());
        assert!(e.decrypt(&StoredValue { nonce: &[], ..s }, &rec()).is_err());
        assert!(e
            .decrypt(
                &StoredValue {
                    encrypted_dek: &ct.encrypted_dek[..5],
                    ..s
                },
                &rec()
            )
            .is_err());
        // A wrapped "DEK" of the wrong size that still authenticates under the KEK.
        let mut short_dek = ct.encrypted_dek[..NONCE_LEN].to_vec();
        let wrapped = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&e.kek))
            .encrypt(Nonce::from_slice(&short_dek), &[7u8; 16][..])
            .unwrap();
        short_dek.extend_from_slice(&wrapped);
        assert!(e
            .decrypt_legacy(&ct.ciphertext, &ct.nonce, &short_dek)
            .is_err());
    }

    #[test]
    fn seal_open_roundtrip() {
        let e = test_engine();
        let blob = e.seal(b"JBSWY3DPEHPK3PXP").unwrap();
        assert_ne!(blob, b"JBSWY3DPEHPK3PXP");
        let out = e.open(&blob).unwrap();
        assert_eq!(out, b"JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn open_rejects_tampered_blob() {
        let e = test_engine();
        let mut blob = e.seal(b"totp-seed").unwrap();
        let n = blob.len() - 1;
        blob[n] ^= 0xFF;
        assert!(e.open(&blob).is_err());
    }

    #[test]
    fn wrong_kek_fails_decrypt() {
        let e = test_engine();
        let ct = e.encrypt(b"secret", &rec()).unwrap();

        // Build a second engine with a different KEK
        std::env::set_var("SECRETD_KEK", B64.encode([99u8; 32]));
        let e2 = CryptoEngine::from_env().unwrap();
        // Restore correct KEK
        std::env::set_var("SECRETD_KEK", B64.encode([42u8; 32]));

        let result = e2.decrypt(&stored(&ct), &rec());
        assert!(result.is_err(), "wrong KEK should fail to decrypt");
    }
}
