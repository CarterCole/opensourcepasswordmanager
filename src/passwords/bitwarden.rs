//! Reading the logins of a Vaultwarden (or Bitwarden) account.
//!
//! The server only ever holds the vault encrypted, so reading it takes what a
//! Bitwarden client does: derive the master key from the master password (PBKDF2
//! or Argon2id, as the server's prelogin says), sign in (with an API key, or with
//! the master password hash), fetch `/api/sync`, and decrypt the user key, the
//! organization keys and each login with them.
//!
//! Signing in with the account's personal API key (`user.<id>` and its secret,
//! from Account settings → Security → Keys) is preferred: it works with two-step
//! login on and does not trip new-device checks. The master password is still
//! needed, to decrypt.
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::Login;

// ── keys and encrypted strings ───────────────────────────────────────────────

/// A Bitwarden symmetric key: AES-256 key and HMAC-SHA256 key.
#[derive(Clone)]
pub struct SymKey {
    enc: Zeroizing<[u8; 32]>,
    mac: Option<Zeroizing<[u8; 32]>>,
}

impl SymKey {
    /// From the 64 bytes of a user, organization or item key.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        match b.len() {
            64 => {
                let mut enc = Zeroizing::new([0u8; 32]);
                let mut mac = Zeroizing::new([0u8; 32]);
                enc.copy_from_slice(&b[..32]);
                mac.copy_from_slice(&b[32..]);
                Ok(Self {
                    enc,
                    mac: Some(mac),
                })
            }
            32 => {
                let mut enc = Zeroizing::new([0u8; 32]);
                enc.copy_from_slice(b);
                Ok(Self { enc, mac: None })
            }
            n => bail!("a key of {n} bytes; expected 32 or 64"),
        }
    }

    /// The master key stretched with HKDF-Expand into an encryption and a MAC
    /// key, which is what protects the user key.
    pub fn stretch(master_key: &[u8; 32]) -> Result<Self> {
        let hk = hkdf::Hkdf::<Sha256>::from_prk(master_key)
            .map_err(|_| anyhow!("bad master key length"))?;
        let mut enc = Zeroizing::new([0u8; 32]);
        let mut mac = Zeroizing::new([0u8; 32]);
        hk.expand(b"enc", &mut *enc)
            .map_err(|_| anyhow!("hkdf expand"))?;
        hk.expand(b"mac", &mut *mac)
            .map_err(|_| anyhow!("hkdf expand"))?;
        Ok(Self {
            enc,
            mac: Some(mac),
        })
    }

    /// Decrypt an `EncString` of type 0 (`iv|ct`) or 2 (`2.iv|ct|mac`).
    pub fn decrypt(&self, enc_string: &str) -> Result<Zeroizing<Vec<u8>>> {
        let (kind, rest) = match enc_string.split_once('.') {
            Some((k, r)) => (k.parse::<u8>().context("bad encrypted string type")?, r),
            None => (0, enc_string),
        };
        let parts: Vec<&str> = rest.split('|').collect();
        let iv: [u8; 16] = b64(parts.first().copied())?
            .try_into()
            .map_err(|_| anyhow!("bad iv"))?;
        let ct = b64(parts.get(1).copied())?;
        match kind {
            0 => {}
            2 => {
                let mac_key = self
                    .mac
                    .as_ref()
                    .ok_or_else(|| anyhow!("encrypted string has a MAC, the key does not"))?;
                let tag = b64(parts.get(2).copied())?;
                let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&**mac_key)
                    .map_err(|_| anyhow!("hmac key"))?;
                m.update(&iv);
                m.update(&ct);
                m.verify_slice(&tag)
                    .map_err(|_| anyhow!("wrong key or damaged data (MAC mismatch)"))?;
            }
            k => bail!("unsupported encrypted string type {k}"),
        }
        use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
        let pt = cbc::Decryptor::<aes::Aes256>::new((&*self.enc).into(), (&iv).into())
            .decrypt_padded_vec_mut::<Pkcs7>(&ct)
            .map_err(|_| anyhow!("decryption failed"))?;
        Ok(Zeroizing::new(pt))
    }

    /// Decrypt to text.
    pub fn decrypt_str(&self, enc_string: &str) -> Result<String> {
        String::from_utf8(self.decrypt(enc_string)?.to_vec())
            .map_err(|_| anyhow!("decrypted text is not UTF-8"))
    }

    /// Encrypt as an `EncString` of type 2. Bitwarden clients write these; here
    /// it serves tests.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<String> {
        use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
        let mac_key = self.mac.as_ref().ok_or_else(|| anyhow!("no MAC key"))?;
        let mut iv = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut iv);
        let ct = cbc::Encryptor::<aes::Aes256>::new((&*self.enc).into(), (&iv).into())
            .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
        let mut m =
            <Hmac<Sha256> as Mac>::new_from_slice(&**mac_key).map_err(|_| anyhow!("hmac"))?;
        m.update(&iv);
        m.update(&ct);
        let tag = m.finalize().into_bytes();
        Ok(format!(
            "2.{}|{}|{}",
            B64.encode(iv),
            B64.encode(ct),
            B64.encode(tag)
        ))
    }
}

fn b64(s: Option<&str>) -> Result<Vec<u8>> {
    B64.decode(s.ok_or_else(|| anyhow!("encrypted string is incomplete"))?)
        .map_err(|_| anyhow!("encrypted string is not base64"))
}

/// Decrypt an RSA-encrypted `EncString` (type 3: OAEP-SHA256, type 4:
/// OAEP-SHA1) with the account's private key (PKCS#8 DER).
pub fn rsa_decrypt(private_key_der: &[u8], enc_string: &str) -> Result<Zeroizing<Vec<u8>>> {
    use openssl::{md::Md, pkey::PKey, pkey_ctx::PkeyCtx, rsa::Padding};
    let (kind, rest) = enc_string
        .split_once('.')
        .ok_or_else(|| anyhow!("not an RSA encrypted string"))?;
    let md = match kind {
        "3" | "5" => Md::sha256(),
        "4" | "6" => Md::sha1(),
        k => bail!("unsupported RSA encrypted string type {k}"),
    };
    let ct = b64(rest.split('|').next())?;
    let key = PKey::private_key_from_der(private_key_der).context("bad private key")?;
    let mut ctx = PkeyCtx::new(&key)?;
    ctx.decrypt_init()?;
    ctx.set_rsa_padding(Padding::PKCS1_OAEP)?;
    ctx.set_rsa_oaep_md(md)?;
    ctx.set_rsa_mgf1_md(md)?;
    let mut out = Zeroizing::new(Vec::new());
    ctx.decrypt_to_vec(&ct, &mut out)
        .map_err(|_| anyhow!("RSA decryption failed"))?;
    Ok(out)
}

// ── key derivation ───────────────────────────────────────────────────────────

/// The account's key-derivation settings, from prelogin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kdf {
    Pbkdf2 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    },
}

impl Kdf {
    fn from_prelogin(v: &Value) -> Result<Self> {
        let n = |k: &str| v.get(k).and_then(Value::as_u64).map(|n| n as u32);
        match n("kdf").unwrap_or(0) {
            0 => Ok(Kdf::Pbkdf2 {
                iterations: n("kdfIterations").unwrap_or(600_000),
            }),
            1 => Ok(Kdf::Argon2id {
                iterations: n("kdfIterations").unwrap_or(3),
                memory_mib: n("kdfMemory").unwrap_or(64),
                parallelism: n("kdfParallelism").unwrap_or(4),
            }),
            k => bail!("unknown key derivation function {k}"),
        }
    }

    fn check(&self) -> Result<()> {
        // Bounds that keep a hostile or broken server from making us spin or
        // allocate without end, generous enough for any real account.
        match *self {
            Kdf::Pbkdf2 { iterations } if (5_000..=10_000_000).contains(&iterations) => Ok(()),
            Kdf::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } if (1..=100).contains(&iterations)
                && (16..=1024).contains(&memory_mib)
                && (1..=16).contains(&parallelism) =>
            {
                Ok(())
            }
            _ => bail!("the server asked for key derivation settings out of range: {self:?}"),
        }
    }
}

/// The master key: the master password stretched with the account's KDF, salted
/// with its email address.
pub fn master_key(password: &str, email: &str, kdf: &Kdf) -> Result<Zeroizing<[u8; 32]>> {
    kdf.check()?;
    let email = email.trim().to_lowercase();
    let mut out = Zeroizing::new([0u8; 32]);
    match *kdf {
        Kdf::Pbkdf2 { iterations } => {
            openssl::pkcs5::pbkdf2_hmac(
                password.as_bytes(),
                email.as_bytes(),
                iterations as usize,
                openssl::hash::MessageDigest::sha256(),
                &mut *out,
            )?;
        }
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => {
            let salt = Sha256::digest(email.as_bytes());
            let params = argon2::Params::new(memory_mib * 1024, iterations, parallelism, Some(32))
                .map_err(|e| anyhow!("argon2 parameters: {e}"))?;
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                .hash_password_into(password.as_bytes(), &salt, &mut *out)
                .map_err(|e| anyhow!("argon2: {e}"))?;
        }
    }
    Ok(out)
}

/// What the client sends to sign in with the master password: one more PBKDF2
/// round of the master key, salted with the password.
pub fn master_password_hash(master_key: &[u8; 32], password: &str) -> Result<String> {
    let mut out = [0u8; 32];
    openssl::pkcs5::pbkdf2_hmac(
        master_key,
        password.as_bytes(),
        1,
        openssl::hash::MessageDigest::sha256(),
        &mut out,
    )?;
    Ok(B64.encode(out))
}

// ── the account ──────────────────────────────────────────────────────────────

/// How to reach and open a Vaultwarden account.
pub struct Account<'a> {
    /// The server's base URL, e.g. `https://vault.example.com`.
    pub server_url: &'a str,
    pub email: &'a str,
    pub master_password: &'a str,
    /// The personal API key (`user.<uuid>`) and its secret, if given.
    pub api_key: Option<(&'a str, &'a str)>,
    /// Identifies this client to the server; stable per sync source.
    pub device_id: &'a str,
}

/// A login read from the account.
#[derive(Debug, Clone)]
pub struct RemoteLogin {
    pub id: String,
    pub revision: String,
    pub login: Login,
}

/// Everything the account's vault holds that is a live login.
#[derive(Debug, Default)]
pub struct Vault {
    pub logins: Vec<RemoteLogin>,
    /// Items that could not be decrypted: `(id, reason)`.
    pub failed: Vec<(String, String)>,
}

/// Bitwarden device type sent when signing in: 25 is "Linux CLI".
const DEVICE_TYPE: &str = "25";

/// Sign in and read every login in the account, including those in its
/// organizations. Items in the trash are left out.
pub async fn fetch(http: &reqwest::Client, acct: &Account<'_>) -> Result<Vault> {
    let base = acct.server_url.trim().trim_end_matches('/');
    let parsed = url::Url::parse(base).context("the server URL is not a URL")?;
    if !matches!(parsed.scheme(), "https" | "http") {
        bail!("the server URL must be http(s)");
    }

    let prelogin: Value = http
        .post(format!("{base}/identity/accounts/prelogin"))
        .json(&serde_json::json!({ "email": acct.email }))
        .send()
        .await
        .context("could not reach the server")?
        .error_for_status()
        .context("prelogin was refused")?
        .json()
        .await
        .context("prelogin answer is not JSON")?;
    let kdf = Kdf::from_prelogin(&camel(prelogin))?;

    // The KDF is deliberately slow; keep it off the async workers.
    let (password, email, k) = (
        Zeroizing::new(acct.master_password.to_string()),
        acct.email.to_string(),
        kdf.clone(),
    );
    let mk = tokio::task::spawn_blocking(move || master_key(&password, &email, &k))
        .await
        .context("key derivation task")??;

    let mut form: Vec<(&str, String)> = vec![
        ("deviceIdentifier", acct.device_id.to_string()),
        ("deviceName", "secretd".into()),
        ("deviceType", DEVICE_TYPE.into()),
    ];
    match acct.api_key {
        Some((id, secret)) => {
            form.push(("grant_type", "client_credentials".into()));
            form.push(("scope", "api".into()));
            form.push(("client_id", id.into()));
            form.push(("client_secret", secret.into()));
        }
        None => {
            form.push(("grant_type", "password".into()));
            form.push(("scope", "api offline_access".into()));
            form.push(("client_id", "cli".into()));
            form.push(("username", acct.email.into()));
            form.push(("password", master_password_hash(&mk, acct.master_password)?));
        }
    }
    let resp = http
        .post(format!("{base}/identity/connect/token"))
        .header(
            "Auth-Email",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(acct.email),
        )
        .form(&form)
        .send()
        .await
        .context("could not reach the server")?;
    let status = resp.status();
    let token: Value = camel(resp.json().await.unwrap_or(Value::Null));
    if !status.is_success() {
        bail!("{}", sign_in_error(&token, acct.api_key.is_some()));
    }
    let access = token
        .get("access_token")
        .or_else(|| token.get("accessToken"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("the server signed in without an access token"))?;

    let sync: Value = http
        .get(format!("{base}/api/sync?excludeDomains=true"))
        .bearer_auth(access)
        .send()
        .await
        .context("could not reach the server")?
        .error_for_status()
        .context("reading the vault was refused")?
        .json()
        .await
        .context("vault answer is not JSON")?;
    open_vault(&camel(sync), &mk)
}

fn sign_in_error(v: &Value, api_key: bool) -> String {
    if v.get("twoFactorProviders").is_some() || v.get("twoFactorProviders2").is_some() {
        return "the account has two-step login on: add its API key (client_id user.… and \
                client_secret, from Account settings → Security → Keys)"
            .into();
    }
    let detail = v
        .pointer("/errorModel/message")
        .or_else(|| v.get("error_description"))
        .or_else(|| v.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("sign-in failed");
    if api_key {
        format!("sign-in with the API key failed: {detail}")
    } else {
        format!("sign-in failed: {detail}")
    }
}

/// Decrypt a `/api/sync` answer (keys already camelCase) with the master key.
pub fn open_vault(sync: &Value, master_key: &[u8; 32]) -> Result<Vault> {
    let profile = sync
        .get("profile")
        .ok_or_else(|| anyhow!("the vault has no profile"))?;
    let protected = profile
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("the profile has no key"))?;
    let user_key = SymKey::from_bytes(
        &SymKey::stretch(master_key)?
            .decrypt(protected)
            .map_err(|_| anyhow!("wrong master password (could not decrypt the account key)"))?,
    )?;

    let mut org_keys: std::collections::HashMap<String, SymKey> = Default::default();
    let orgs = profile
        .get("organizations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !orgs.is_empty() {
        let private = profile
            .get("privateKey")
            .and_then(Value::as_str)
            .map(|p| user_key.decrypt(p))
            .transpose()?;
        for org in &orgs {
            let (Some(id), Some(key)) = (
                org.get("id").and_then(Value::as_str),
                org.get("key").and_then(Value::as_str),
            ) else {
                continue;
            };
            let Some(private) = &private else {
                tracing::warn!("vaultwarden: organization {id} but no private key");
                continue;
            };
            match rsa_decrypt(private, key).and_then(|k| SymKey::from_bytes(&k)) {
                Ok(k) => {
                    org_keys.insert(id.to_lowercase(), k);
                }
                Err(e) => tracing::warn!("vaultwarden: organization {id}: {e}"),
            }
        }
    }

    let mut vault = Vault::default();
    for c in sync
        .get("ciphers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        // Type 1 is a login; the trash has a deletedDate.
        if c.get("type").and_then(Value::as_i64) != Some(1)
            || c.get("deletedDate").is_some_and(|d| !d.is_null())
        {
            continue;
        }
        let id = c
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        match open_cipher(c, &user_key, &org_keys) {
            Ok(login) => vault.logins.push(RemoteLogin {
                id,
                revision: c
                    .get("revisionDate")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                login,
            }),
            Err(e) => vault.failed.push((id, e.to_string())),
        }
    }
    Ok(vault)
}

fn open_cipher(
    c: &Value,
    user_key: &SymKey,
    org_keys: &std::collections::HashMap<String, SymKey>,
) -> Result<Login> {
    let owner = match c.get("organizationId").and_then(Value::as_str) {
        Some(org) => org_keys
            .get(&org.to_lowercase())
            .ok_or_else(|| anyhow!("no key for its organization"))?,
        None => user_key,
    };
    // Newer clients give each item its own key, sealed with the owner's.
    let item_key;
    let key = match c.get("key").and_then(Value::as_str) {
        Some(k) => {
            item_key = SymKey::from_bytes(&owner.decrypt(k)?)?;
            &item_key
        }
        None => owner,
    };
    let text = |v: Option<&Value>| -> Result<String> {
        match v.and_then(Value::as_str) {
            Some(s) if !s.is_empty() => key.decrypt_str(s),
            _ => Ok(String::new()),
        }
    };
    let login = c.get("login").cloned().unwrap_or(Value::Null);
    let mut url = String::new();
    for u in login
        .get("uris")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        url = text(u.get("uri"))?;
        if !url.is_empty() {
            break;
        }
    }
    Ok(Login {
        title: text(c.get("name"))?,
        url,
        username: text(login.get("username"))?,
        password: text(login.get("password"))?,
        notes: text(c.get("notes"))?,
        totp: text(login.get("totp"))?,
    }
    .trimmed())
}

/// Vaultwarden before 1.28 answers in PascalCase, later in camelCase: make every
/// object key start lowercase.
pub fn camel(v: Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.into_iter()
                .map(|(k, v)| {
                    let mut c = k.chars();
                    let k = match c.next() {
                        Some(f) => f.to_lowercase().chain(c).collect(),
                        None => k,
                    };
                    (k, camel(v))
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.into_iter().map(camel).collect()),
        v => v,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key64() -> SymKey {
        let mut b = [0u8; 64];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
        SymKey::from_bytes(&b).unwrap()
    }

    #[test]
    fn enc_string_round_trip_and_mac_check() {
        let k = key64();
        let e = k.encrypt(b"hunter2").unwrap();
        assert!(e.starts_with("2."));
        assert_eq!(k.decrypt_str(&e).unwrap(), "hunter2");
        // Another key fails on the MAC, not with garbage.
        let err = key64().decrypt(&e).unwrap_err().to_string();
        assert!(err.contains("MAC"), "{err}");
    }

    #[test]
    fn pbkdf2_master_key_salts_with_email() {
        // The salt is the trimmed, lowercased email; checked against an
        // independent PBKDF2 below.
        let kdf = Kdf::Pbkdf2 { iterations: 5000 };
        let a = master_key("password", " User@Example.com ", &kdf).unwrap();
        let mut b = [0u8; 32];
        pbkdf2_ref(b"password", b"user@example.com", 5000, &mut b);
        assert_eq!(*a, b);
        assert!(master_key("p", "e", &Kdf::Pbkdf2 { iterations: 1 }).is_err());
    }

    /// A plain PBKDF2-HMAC-SHA256, to check the OpenSSL call is wired right.
    fn pbkdf2_ref(pw: &[u8], salt: &[u8], iters: u32, out: &mut [u8; 32]) {
        let prf = |data: &[u8]| {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(pw).unwrap();
            m.update(data);
            m.finalize().into_bytes()
        };
        let mut u = prf(&[salt, &1u32.to_be_bytes()].concat());
        let mut t = u;
        for _ in 1..iters {
            u = prf(&u);
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        out.copy_from_slice(&t);
    }

    #[test]
    fn camel_lowercases_keys() {
        let v = camel(serde_json::json!({"Profile": {"Key": "k", "Organizations": [{"Id": "x"}]}}));
        assert_eq!(v.pointer("/profile/organizations/0/id").unwrap(), "x");
    }
}
