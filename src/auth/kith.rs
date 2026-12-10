//! Kith access tokens: how an agent identity proves who it is to secretd.
//!
//! A Kith hub (https://github.com/CarterCole/kith) issues RFC 9068 access tokens
//! (`typ: at+jwt`, EdDSA) after an agent signs in with its agent device key or as an
//! instance that device certified (`kith agent login`). secretd is then a *resource
//! server* for those tokens: it checks them against the hub's JWKS exactly as Kith's
//! spec §3.5 requires, and reads who the caller is from `sub` (the identity's DID),
//! `dev` (the device), `inst` (the instance label) and `amr` (which says `agent`).
//!
//! [`verify_access_token`] is pure and is run against the spec's conformance vectors
//! (`tests/fixtures/kith/tokens.json`). [`KithAgentVerifier`] adds fetching and
//! caching the hub's JWKS.
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{jwk::Jwk, Algorithm, DecodingKey};
use serde_json::Value;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

/// Clock tolerance, each way (spec §3.5).
pub const LEEWAY_SECS: i64 = 60;
/// How long a fetched JWKS is trusted before it is fetched again.
const JWKS_TTL: Duration = Duration::from_secs(300);
/// A token naming a key we do not have makes us refetch, but no more often than this,
/// so a stream of junk tokens cannot make us hammer the hub.
const JWKS_MIN_REFRESH: Duration = Duration::from_secs(30);

/// What a verified access token says about its caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPrincipal {
    /// The hub that issued the token.
    pub issuer: String,
    /// The identity's DID (`sub`).
    pub subject: String,
    /// The device that signed the session (`dev`), if the token names one.
    pub device: Option<String>,
    /// The instance label (`inst`), for a key an agent device certified.
    pub instance: Option<String>,
    /// Authentication methods; an agent's login carries `agent`.
    pub amr: Vec<String>,
    /// Assurance level, 1 to 3. An agent's is always 1.
    pub aal: u8,
    /// The actor (`act.sub`) on a delegated login, when someone acts for `subject`.
    pub actor: Option<String>,
    pub jti: String,
    pub exp: i64,
}

impl AgentPrincipal {
    /// Whether the hub says an agent (an agent device or one of its instances) signed in.
    pub fn is_agent(&self) -> bool {
        self.amr.iter().any(|m| m == "agent")
    }
}

fn b64_json(seg: &str) -> Result<Value> {
    let bytes = URL_SAFE_NO_PAD
        .decode(seg)
        .map_err(|_| anyhow!("token segment is not base64url"))?;
    serde_json::from_slice(&bytes).map_err(|_| anyhow!("token segment is not JSON"))
}

/// A NumericDate (RFC 7519): an integer, or a finite number we round down.
fn numeric_date(v: Option<&Value>, name: &str) -> Result<Option<i64>> {
    match v {
        None => Ok(None),
        Some(v) => {
            if let Some(i) = v.as_i64() {
                return Ok(Some(i));
            }
            match v.as_f64() {
                Some(f) if f.is_finite() && f.abs() < 1e17 => Ok(Some(f.floor() as i64)),
                _ => bail!("{name} is not a NumericDate"),
            }
        }
    }
}

/// `inst`: 1 to 64 characters of `A-Z a-z 0-9 . _ : -` (spec §3.2.1).
pub fn is_instance_label(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn non_empty_str<'a>(v: Option<&'a Value>, name: &str) -> Result<&'a str> {
    v.and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("{name} must be a non-empty string"))
}

/// Verify a Kith access token against `jwks` as of `now`, for `issuer` and
/// `audience`. Every check in Kith spec §3.5; any failure refuses the token.
pub fn verify_access_token(
    token: &str,
    jwks: &Value,
    issuer: &str,
    audience: &str,
    now: i64,
) -> Result<AgentPrincipal> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        bail!("an access token has three non-empty segments");
    }
    let header = b64_json(parts[0])?;
    let claims = b64_json(parts[1])?;

    // typ: at+jwt, or application/at+jwt; media types ignore case.
    let typ = header
        .get("typ")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("access token has no typ"))?
        .to_ascii_lowercase();
    if typ != "at+jwt" && typ != "application/at+jwt" {
        bail!("token typ is not at+jwt");
    }
    // EdDSA only: never let the token choose `none`, HMAC or another curve.
    if header.get("alg").and_then(Value::as_str) != Some("EdDSA") {
        bail!("access token alg must be EdDSA");
    }
    // A kid is required, even when the JWKS holds one key.
    let kid = non_empty_str(header.get("kid"), "kid")?;
    let jwk = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("JWKS has no keys"))?
        .iter()
        .filter(|k| k.get("kid").and_then(Value::as_str) == Some(kid))
        .filter(|k| k.get("kty").and_then(Value::as_str) == Some("OKP"))
        .filter(|k| k.get("crv").and_then(Value::as_str) == Some("Ed25519"))
        .filter(|k| {
            k.get("use")
                .and_then(Value::as_str)
                .is_none_or(|u| u == "sig")
        })
        .find_map(|k| serde_json::from_value::<Jwk>(k.clone()).ok())
        .ok_or_else(|| anyhow!("no Ed25519 key {kid:?} in the hub's JWKS"))?;
    let key = DecodingKey::from_jwk(&jwk).context("unusable signing key")?;
    let message = format!("{}.{}", parts[0], parts[1]);
    let ok = jsonwebtoken::crypto::verify(parts[2], message.as_bytes(), &key, Algorithm::EdDSA)
        .unwrap_or(false);
    if !ok {
        bail!("access token signature does not verify");
    }

    // iss is the hub; aud is one string equal to ours (a list is refused).
    if claims.get("iss").and_then(Value::as_str) != Some(issuer) {
        bail!("access token is from another issuer");
    }
    match claims.get("aud") {
        Some(Value::String(a)) if a == audience => {}
        _ => bail!("access token is not for this audience"),
    }

    let exp = numeric_date(claims.get("exp"), "exp")?.ok_or_else(|| anyhow!("no exp"))?;
    let iat = numeric_date(claims.get("iat"), "iat")?.ok_or_else(|| anyhow!("no iat"))?;
    let nbf = numeric_date(claims.get("nbf"), "nbf")?;
    // Expired once exp + leeway is reached ("now must be before exp").
    if now >= exp.saturating_add(LEEWAY_SECS) {
        bail!("access token has expired");
    }
    if iat > now + LEEWAY_SECS {
        bail!("access token is issued in the future");
    }
    if nbf.is_some_and(|nbf| nbf > now + LEEWAY_SECS) {
        bail!("access token is not valid yet");
    }

    let subject = non_empty_str(claims.get("sub"), "sub")?.to_string();
    let jti = non_empty_str(claims.get("jti"), "jti")?.to_string();
    let aal = match claims.get("aal").and_then(Value::as_u64) {
        Some(a @ 1..=3) => a as u8,
        _ => bail!("aal must be the integer 1, 2 or 3"),
    };

    // org / pol provenance (§10): shape only; secretd does not consume them.
    if let Some(org) = claims.get("org") {
        if org.as_str().is_none_or(|s| s.is_empty()) {
            bail!("org must be a non-empty string");
        }
    }
    if let Some(pol) = claims.get("pol") {
        if claims.get("org").is_none() {
            bail!("pol needs an org");
        }
        let root_ok = pol
            .get("root")
            .and_then(Value::as_str)
            .is_some_and(|r| !r.is_empty());
        let rev_ok = pol.get("rev").is_some_and(|r| r.is_u64());
        if !pol.is_object() || !root_ok || !rev_ok {
            bail!("pol must be {{root, rev}}");
        }
    }
    if let Some(assumed) = claims.get("assumed") {
        let a = assumed
            .as_str()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| anyhow!("assumed must be a non-empty string"))?;
        let held = claims
            .get("roles")
            .and_then(Value::as_array)
            .is_some_and(|r| r.iter().any(|r| r.as_str() == Some(a)));
        if !held {
            bail!("assumed is not one of roles");
        }
    }

    // inst, when present, is a label; anything else (null included) refuses it.
    let instance = match claims.get("inst") {
        None => None,
        Some(Value::String(s)) if is_instance_label(s) => Some(s.clone()),
        Some(_) => bail!("inst is not an instance label"),
    };
    let device = claims
        .get("dev")
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty())
        .map(str::to_string);
    let amr = claims
        .get("amr")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|m| m.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let actor = claims
        .get("act")
        .and_then(|a| a.get("sub"))
        .and_then(Value::as_str)
        .map(str::to_string);

    Ok(AgentPrincipal {
        issuer: issuer.to_string(),
        subject,
        device,
        instance,
        amr,
        aal,
        actor,
        jti,
        exp,
    })
}

/// Verifies agents' access tokens for one hub and one audience, fetching the hub's
/// JWKS through its discovery document and caching it.
pub struct KithAgentVerifier {
    issuer: String,
    audience: String,
    http: reqwest::Client,
    jwks: RwLock<Option<(Instant, Value)>>,
    /// A JWKS given up front, never fetched (tests).
    fixed: Option<Value>,
}

impl KithAgentVerifier {
    pub fn new(issuer: &str, audience: &str) -> Result<Self> {
        let issuer = issuer.trim_end_matches('/').to_string();
        super::oidc::require_secure_url("Kith agent issuer", &issuer)?;
        if audience.trim().is_empty() {
            bail!("the Kith agent audience must not be empty");
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            issuer,
            audience: audience.to_string(),
            http,
            jwks: RwLock::new(None),
            fixed: None,
        })
    }

    /// A verifier with a fixed JWKS that never fetches (tests).
    pub fn with_jwks(issuer: &str, audience: &str, jwks: Value) -> Self {
        Self {
            issuer: issuer.trim_end_matches('/').to_string(),
            audience: audience.to_string(),
            http: reqwest::Client::new(),
            jwks: RwLock::new(None),
            fixed: Some(jwks),
        }
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    async fn fetch_jwks(&self) -> Result<Value> {
        #[derive(serde::Deserialize)]
        struct Discovery {
            issuer: String,
            jwks_uri: String,
        }
        let d: Discovery = self
            .http
            .get(format!("{}/.well-known/openid-configuration", self.issuer))
            .send()
            .await
            .context("fetching the Kith hub's discovery document")?
            .error_for_status()?
            .json()
            .await
            .context("parsing the Kith hub's discovery document")?;
        if d.issuer.trim_end_matches('/') != self.issuer {
            bail!("discovery issuer {:?} is not {:?}", d.issuer, self.issuer);
        }
        super::oidc::require_secure_url("jwks_uri", &d.jwks_uri)?;
        if self.issuer.starts_with("https://") && !d.jwks_uri.starts_with("https://") {
            bail!("jwks_uri must be https, like the issuer");
        }
        let jwks: Value = self
            .http
            .get(&d.jwks_uri)
            .send()
            .await
            .context("fetching the Kith hub's JWKS")?
            .error_for_status()?
            .json()
            .await
            .context("parsing the Kith hub's JWKS")?;
        Ok(jwks)
    }

    /// The cached JWKS, fetched when stale, or when `refresh` and the last fetch is
    /// older than [`JWKS_MIN_REFRESH`] (a key rotated at the hub).
    async fn jwks(&self, refresh: bool) -> Result<Value> {
        if let Some(jwks) = &self.fixed {
            return Ok(jwks.clone());
        }
        if let Some((at, jwks)) = &*self.jwks.read().await {
            let age = at.elapsed();
            if age < JWKS_TTL && !(refresh && age >= JWKS_MIN_REFRESH) {
                return Ok(jwks.clone());
            }
        }
        let jwks = self.fetch_jwks().await?;
        *self.jwks.write().await = Some((Instant::now(), jwks.clone()));
        Ok(jwks)
    }

    /// Verify `token` now.
    pub async fn verify(&self, token: &str) -> Result<AgentPrincipal> {
        let now = chrono::Utc::now().timestamp();
        let jwks = self.jwks(false).await?;
        match verify_access_token(token, &jwks, &self.issuer, &self.audience, now) {
            Ok(p) => Ok(p),
            Err(e) if e.to_string().starts_with("no Ed25519 key") => {
                let jwks = self.jwks(true).await?;
                verify_access_token(token, &jwks, &self.issuer, &self.audience, now)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Kith's shared conformance vectors for resource servers (spec §3.5).
    #[test]
    fn passes_the_kith_access_token_vectors() {
        let v: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/kith/tokens.json")).unwrap();
        let (iss, aud, now) = (
            v["issuer"].as_str().unwrap(),
            v["audience"].as_str().unwrap(),
            v["now"].as_i64().unwrap(),
        );
        assert_eq!(v["leeway"].as_i64(), Some(LEEWAY_SECS));
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() > 50);
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let got = verify_access_token(c["token"].as_str().unwrap(), &v["jwks"], iss, aud, now);
            assert_eq!(
                got.is_ok(),
                c["valid"].as_bool().unwrap(),
                "{name}: {got:?}"
            );
            let Ok(p) = got else { continue };
            let want = &c["claims"];
            assert_eq!(Some(p.subject.as_str()), want["sub"].as_str(), "{name}");
            assert_eq!(Some(p.jti.as_str()), want["jti"].as_str(), "{name}");
            assert_eq!(Some(p.aal as u64), want["aal"].as_u64(), "{name}");
            if let Some(inst) = c.get("principal_inst") {
                assert_eq!(p.instance.as_deref(), inst.as_str(), "{name}");
            }
            if let Some(dev) = want.get("dev") {
                assert_eq!(p.device.as_deref(), dev.as_str(), "{name}");
            }
        }
    }

    #[test]
    fn instance_labels() {
        assert!(is_instance_label("worker-7"));
        assert!(is_instance_label("Az09._:-"));
        for bad in ["", "a b", "a/b", "é", &"a".repeat(65)] {
            assert!(!is_instance_label(bad), "{bad:?}");
        }
    }
}
