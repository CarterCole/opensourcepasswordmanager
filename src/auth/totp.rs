//! TOTP (RFC 6238) two-factor authentication and single-use backup codes.
//!
//! The TOTP seed is generated server-side, shown to the user once as an
//! `otpauth://` provisioning URI (and QR), and stored only in encrypted form
//! (see [`seal_seed`]), bound to the user's row. Enrollment is confirmed by a
//! verify step so a mistyped seed can never lock a user out.

use anyhow::{anyhow, Result};
use rand::RngCore;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

/// Period (seconds) and allowed skew (steps) for verification.
const STEP: u64 = 30;
const SKEW: u8 = 1; // accept the adjacent window on each side
const DIGITS: usize = 6;
const ISSUER: &str = "secretd";

/// What a TOTP seed is sealed as, with the user's id (see [`crate::core::crypto::seal_context`]).
pub const SEED_SEAL_KIND: &str = "users.totp_secret";

/// Seal a user's TOTP seed for `users.totp_secret_encrypted`, bound to that user, so
/// a seed copied into another user's row does not open there. Store it with
/// `totp_secret_aad_version` = [`crate::core::crypto::AAD_V1`].
pub fn seal_seed(crypto: &crate::core::CryptoEngine, user_id: Uuid, seed: &str) -> Result<Vec<u8>> {
    crypto.seal_bound(
        seed.as_bytes(),
        &crate::core::crypto::seal_context(SEED_SEAL_KIND, user_id),
    )
}

/// Open a user's sealed TOTP seed; `aad_version` is the row's `totp_secret_aad_version`.
pub fn open_seed(
    crypto: &crate::core::CryptoEngine,
    user_id: Uuid,
    sealed: &[u8],
    aad_version: i16,
) -> Result<String> {
    let bytes = crypto.open_versioned(
        sealed,
        aad_version,
        &crate::core::crypto::seal_context(SEED_SEAL_KIND, user_id),
        &format!("the TOTP seed of user {user_id}"),
    )?;
    String::from_utf8(bytes).map_err(|_| anyhow!("TOTP seed is not UTF-8"))
}

pub struct TotpService;

impl TotpService {
    /// Generate a fresh random base32 TOTP secret (160 bits).
    pub fn generate_secret() -> String {
        let mut bytes = [0u8; 20];
        rand::thread_rng().fill_bytes(&mut bytes);
        Secret::Raw(bytes.to_vec()).to_encoded().to_string()
    }

    fn totp(secret_b32: &str, account: &str) -> Result<TOTP> {
        let secret = Secret::Encoded(secret_b32.to_string())
            .to_bytes()
            .map_err(|e| anyhow!("invalid TOTP secret: {e:?}"))?;
        TOTP::new(
            Algorithm::SHA1,
            DIGITS,
            SKEW,
            STEP,
            secret,
            Some(ISSUER.to_string()),
            account.to_string(),
        )
        .map_err(|e| anyhow!("totp init: {e}"))
    }

    /// `otpauth://` provisioning URI for authenticator apps.
    pub fn provisioning_uri(secret_b32: &str, account: &str) -> Result<String> {
        Ok(Self::totp(secret_b32, account)?.get_url())
    }

    /// Base64-encoded PNG QR code for the provisioning URI.
    pub fn qr_base64(secret_b32: &str, account: &str) -> Result<String> {
        Self::totp(secret_b32, account)?
            .get_qr_base64()
            .map_err(|e| anyhow!("qr: {e}"))
    }

    /// Verify a 6-digit code against the secret, allowing ±1 time step of skew.
    ///
    /// This alone lets a code be used again for as long as it is valid (up to 90
    /// seconds); sign-ins and other checks for a known user go through
    /// [`TotpService::verify_once`] instead.
    pub fn verify(secret_b32: &str, code: &str, account: &str) -> bool {
        Self::matching_step(secret_b32, code, account).is_some()
    }

    /// Like [`TotpService::verify`], but each time step is accepted at most once per
    /// `user` (RFC 6238 §5.2): a code someone has watched being typed, or caught in
    /// a log, cannot be used again, and neither can an older one once a newer one
    /// has been. The record is in memory, so it is per instance, like the throttle.
    pub fn verify_once(user: Uuid, secret_b32: &str, code: &str, account: &str) -> bool {
        match Self::matching_step(secret_b32, code, account) {
            Some(step) => used_steps::claim(user, step),
            None => false,
        }
    }

    /// The time step (Unix time / [`STEP`]) whose code `code` is, within the allowed
    /// skew of now; `None` if it matches none of them.
    fn matching_step(secret_b32: &str, code: &str, account: &str) -> Option<u64> {
        let code = code.trim();
        if code.len() != DIGITS || !code.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let t = Self::totp(secret_b32, account).ok()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs()
            / STEP;
        let skew = u64::from(SKEW);
        // Check every candidate, so the time taken does not say which one matched.
        let mut found = None;
        for step in now.saturating_sub(skew)..=now + skew {
            if super::constant_time_eq(t.generate(step * STEP).as_bytes(), code.as_bytes()) {
                found = Some(step);
            }
        }
        found
    }
}

/// The newest time step each user has signed in with.
mod used_steps {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use uuid::Uuid;

    /// Beyond this many users, records too old to matter are dropped.
    const MAX_USERS: usize = 10_000;

    fn store() -> &'static Mutex<HashMap<Uuid, u64>> {
        static S: OnceLock<Mutex<HashMap<Uuid, u64>>> = OnceLock::new();
        S.get_or_init(|| Mutex::new(HashMap::new()))
    }

    /// Record `step` as used by `user`; false if it (or a later one) already was.
    pub(super) fn claim(user: Uuid, step: u64) -> bool {
        let mut map = store().lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_USERS {
            // A step more than the skew behind this one can never match again.
            let horizon = step.saturating_sub(2 * u64::from(super::SKEW) + 1);
            map.retain(|_, s| *s >= horizon);
        }
        match map.get(&user) {
            Some(last) if *last >= step => false,
            _ => {
                map.insert(user, step);
                true
            }
        }
    }
}

/// Single-use recovery codes, used if the authenticator device is lost.
pub struct BackupCodes;

impl BackupCodes {
    /// Number of codes issued per enrollment.
    pub const COUNT: usize = 10;

    /// Generate `COUNT` human-friendly codes (shown once) paired with their
    /// Argon2 hashes (stored). Returns `(plaintext_codes, hashes)`.
    pub fn generate() -> Result<(Vec<String>, Vec<String>)> {
        let mut plain = Vec::with_capacity(Self::COUNT);
        let mut hashes = Vec::with_capacity(Self::COUNT);
        for _ in 0..Self::COUNT {
            let mut raw = [0u8; 6];
            rand::thread_rng().fill_bytes(&mut raw);
            // 12 hex chars, grouped for readability: "abcd-ef12-3456"
            let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
            let code = format!("{}-{}-{}", &hex[0..4], &hex[4..8], &hex[8..12]);
            let hash = crate::auth::ApiKeyService::hash(&code)?;
            plain.push(code);
            hashes.push(hash);
        }
        Ok((plain, hashes))
    }

    /// If `code` matches one of `hashes`, return the index of the consumed code
    /// so the caller can remove it. `None` if no match.
    pub fn consume(code: &str, hashes: &[String]) -> Option<usize> {
        let code = code.trim();
        hashes
            .iter()
            .position(|h| crate::auth::ApiKeyService::verify(code, h))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totp_rs::{Algorithm, Secret, TOTP};

    #[test]
    fn verify_accepts_current_code() {
        let secret = TotpService::generate_secret();
        let bytes = Secret::Encoded(secret.clone()).to_bytes().unwrap();
        let t = TOTP::new(
            Algorithm::SHA1,
            DIGITS,
            SKEW,
            STEP,
            bytes,
            None,
            "me".into(),
        )
        .unwrap();
        let code = t.generate_current().unwrap();
        assert!(TotpService::verify(&secret, &code, "me"));
    }

    #[test]
    fn verify_once_refuses_a_replayed_code() {
        let secret = TotpService::generate_secret();
        let bytes = Secret::Encoded(secret.clone()).to_bytes().unwrap();
        let t = TOTP::new(
            Algorithm::SHA1,
            DIGITS,
            SKEW,
            STEP,
            bytes,
            None,
            "me".into(),
        )
        .unwrap();
        let now = t.generate_current().unwrap();
        let earlier = t.generate(t.next_step_current().unwrap() - 2 * STEP);
        let (alice, bob) = (Uuid::new_v4(), Uuid::new_v4());
        assert!(TotpService::verify_once(alice, &secret, &now, "me"));
        assert!(
            !TotpService::verify_once(alice, &secret, &now, "me"),
            "replay"
        );
        // An older code is no good once a newer one has been used...
        assert!(!TotpService::verify_once(alice, &secret, &earlier, "me"));
        // ...but someone else's use does not spend it.
        assert!(TotpService::verify_once(bob, &secret, &now, "me"));
    }

    #[test]
    fn verify_rejects_wrong_code() {
        let secret = TotpService::generate_secret();
        assert!(!TotpService::verify(&secret, "000000", "me"));
        assert!(!TotpService::verify(&secret, "not-a-code", "me"));
    }

    #[test]
    fn provisioning_uri_has_issuer_and_secret() {
        let secret = TotpService::generate_secret();
        let uri = TotpService::provisioning_uri(&secret, "me@example.com").unwrap();
        assert!(uri.starts_with("otpauth://totp/"));
        assert!(uri.contains("issuer=secretd"));
        assert!(uri.contains(&format!("secret={secret}")));
    }

    #[test]
    fn backup_codes_roundtrip_and_single_use() {
        let (plain, hashes) = BackupCodes::generate().unwrap();
        assert_eq!(plain.len(), BackupCodes::COUNT);
        let idx = BackupCodes::consume(&plain[3], &hashes).expect("code should match");
        assert_eq!(idx, 3);
        assert!(BackupCodes::consume("wrong-code-000", &hashes).is_none());
    }
}
