//! Server configuration — 12-factor env vars + optional TOML file.
//!
//! Security posture: the server **fails closed**. Secrets that would be
//! catastrophic to default (the JWT signing key, the dev root token) have no
//! built-in fallback value. A missing or weak value aborts startup rather than
//! silently booting with a publicly-known credential.
use anyhow::{bail, Context, Result};
use serde::Deserialize;

/// Minimum length for the JWT signing secret (HS256). 32 bytes of entropy.
const MIN_JWT_SECRET_LEN: usize = 32;
/// Minimum length for an explicitly-configured dev root token.
const MIN_DEV_TOKEN_LEN: usize = 16;

#[derive(Debug, Clone)]
pub struct Config {
    pub listen_addr: String,
    pub database_url: String,
    /// Dev-only master token. `None` unless `SECRETD_DEV_ROOT_TOKEN` is set to a
    /// strong value — there is deliberately no default, so production never ships
    /// with a known backdoor token.
    pub dev_root_token: Option<String>,
    pub jwt_secret: String,
    pub auth: AuthConfig,
    /// Origins (scheme://host[:port]) whose pages may call the API from a browser.
    /// Empty by default: no cross-origin access. From `SECRETD_CORS_ORIGINS`.
    pub cors_origins: Vec<String>,
}

/// Parse `SECRETD_CORS_ORIGINS`: a comma-separated list of exact origins. Strict, as
/// a typo here must stop startup rather than open (or silently fail to open) access;
/// `*` is refused because any site could then drive the API.
fn parse_cors_origins(raw: &str) -> Result<Vec<String>> {
    raw.split(',')
        .map(str::trim)
        .filter(|o| !o.is_empty())
        .map(|o| {
            let url = url::Url::parse(o)
                .with_context(|| format!("SECRETD_CORS_ORIGINS: {o:?} is not an origin"))?;
            // No wildcards: an origin is matched exactly, so `*.example` would
            // never match anything, and the operator would not find out.
            let plain = matches!(url.scheme(), "http" | "https")
                && !o.contains('*')
                && url.host().is_some()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none()
                && url.username().is_empty()
                && url.password().is_none();
            if !plain {
                bail!("SECRETD_CORS_ORIGINS: {o:?} must be scheme://host[:port] and nothing else");
            }
            Ok(url.origin().ascii_serialization())
        })
        .collect()
}

/// Which human login methods are enabled. All default to disabled.
/// API key bearer tokens are always active regardless of these settings.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthConfig {
    /// Enable email+password login. Default: false.
    #[serde(default)]
    pub email: bool,

    /// LDAP provider, if configured.
    pub ldap: Option<LdapConfig>,

    /// OpenID Connect providers (Kith, Okta, Google, ...), zero or more. Kith is
    /// configured from `SECRETD_KITH_*` env vars.
    #[serde(default)]
    pub oidc: Vec<OidcConfig>,

    /// WebAuthn relying-party id (the site's registrable domain, e.g.
    /// "secretd.example.com" or "localhost"). Passkeys are disabled unless set.
    #[serde(default)]
    pub rp_id: Option<String>,

    /// WebAuthn origin, the full URL the UI is served from
    /// (e.g. "https://secretd.example.com"). Required for passkeys.
    #[serde(default)]
    pub rp_origin: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LdapConfig {
    pub url: String,
    pub bind_dn: String,
    pub bind_password: String,
    pub base_dn: String,
    /// Template with `{username}` placeholder. Example: `(uid={username})`
    pub user_filter: String,
    pub email_attr: Option<String>,
    pub display_name_attr: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OidcConfig {
    /// Unique id shown in the UI, e.g. "okta", "github", "google"
    pub id: String,
    pub display_name: String,
    pub issuer: String,
    pub client_id: String,
    /// Omit for a public client (PKCE is always used, so none is needed).
    #[serde(default)]
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    /// Defaults to `openid email profile`; `openid` is always added.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Create a user on first login when none matches. Off by default: new users
    /// are otherwise invited by an administrator. Needs a verified email.
    #[serde(default)]
    pub auto_provision: bool,
    /// Sent as `acr_values` (e.g. `urn:kith:acr:aal2` to demand a strong login), and
    /// enforced: a login whose ID token `acr` does not meet it is refused.
    #[serde(default)]
    pub acr_values: Option<String>,
    /// `(provider role, secretd role)` pairs. When non-empty the provider's `roles`
    /// claim decides access: a login needs at least one mapped role, the session gets
    /// exactly the mapped roles, and users are created on first login.
    #[serde(default)]
    pub role_map: Vec<(String, String)>,
}

/// Parse `god=owner,staff=reader`. Strict: a typo must stop startup, not widen access.
fn parse_role_map(raw: &str) -> Result<Vec<(String, String)>> {
    raw.split(',')
        .map(|pair| {
            let (theirs, ours) = pair
                .split_once('=')
                .map(|(a, b)| (a.trim(), b.trim()))
                .filter(|(a, _)| !a.is_empty())
                .with_context(|| format!("role map entry {pair:?} is not <their role>=<role>"))?;
            if !["owner", "admin", "developer", "reader"].contains(&ours) {
                bail!("role map: {ours:?} is not one of owner, admin, developer, reader");
            }
            Ok((theirs.to_string(), ours.to_string()))
        })
        .collect()
}

/// Path the OIDC callback is served on; the provider's redirect URI must end in it.
pub fn oidc_callback_path(id: &str) -> String {
    format!("/api/v1/auth/oidc/{id}/callback")
}

/// "Sign in with Kith" (https://github.com/CarterCole/kith) from the environment.
/// Enabled by setting `SECRETD_KITH_ISSUER`; returns `None` when it is unset.
fn kith_from_env(rp_origin: Option<&str>) -> Result<Option<OidcConfig>> {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let Some(issuer) = var("SECRETD_KITH_ISSUER") else {
        return Ok(None);
    };
    let client_id = var("SECRETD_KITH_CLIENT_ID")
        .context("SECRETD_KITH_CLIENT_ID is required when SECRETD_KITH_ISSUER is set")?;
    let redirect_uri = match var("SECRETD_KITH_REDIRECT_URI") {
        Some(u) => u,
        None => match rp_origin {
            Some(o) => format!("{}{}", o.trim_end_matches('/'), oidc_callback_path("kith")),
            None => bail!(
                "set SECRETD_KITH_REDIRECT_URI (or SECRETD_RP_ORIGIN) so the Kith hub \
                 knows where to send the user back"
            ),
        },
    };
    let flag = |k: &str| matches!(std::env::var(k).as_deref(), Ok("true") | Ok("1"));
    Ok(Some(OidcConfig {
        id: "kith".into(),
        display_name: "Kith".into(),
        issuer,
        client_id,
        client_secret: var("SECRETD_KITH_CLIENT_SECRET"),
        redirect_uri,
        scopes: var("SECRETD_KITH_SCOPES")
            .map(|s| s.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default(),
        auto_provision: flag("SECRETD_KITH_AUTO_PROVISION"),
        acr_values: var("SECRETD_KITH_ACR_VALUES"),
        role_map: var("SECRETD_KITH_ROLE_MAP")
            .map(|m| parse_role_map(&m))
            .transpose()?
            .unwrap_or_default(),
    }))
}

/// OpenTelemetry export of traces, metrics and logs over OTLP/HTTP. Off by
/// default; when off no exporter is built and logging is exactly as without it.
/// Read separately from [`Config`] because logging is set up before the rest of
/// the configuration is loaded (and validated, with errors that must be logged).
///
/// | Field | Env var (first set wins) | Default |
/// |---|---|---|
/// | `enabled` | `SECRETD_TELEMETRY_ENABLED`; `OTEL_SDK_DISABLED=true` forces off | `false` |
/// | `otlp_endpoint` | `SECRETD_TELEMETRY_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_ENDPOINT` | `http://localhost:4318` |
/// | `service_name` | `SECRETD_TELEMETRY_SERVICE_NAME`, `OTEL_SERVICE_NAME` | the crate name |
/// | `sample_ratio` | `SECRETD_TELEMETRY_SAMPLE_RATIO` | `1.0` |
#[derive(Debug, Clone, PartialEq)]
pub struct TelemetryConfig {
    pub enabled: bool,
    /// OTLP/HTTP base endpoint; `/v1/traces`, `/v1/metrics`, `/v1/logs` are appended.
    pub otlp_endpoint: String,
    /// `service.name` resource attribute.
    pub service_name: String,
    /// Fraction of traces sampled, 0.0-1.0. Metrics and logs are not sampled.
    pub sample_ratio: f64,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            otlp_endpoint: "http://localhost:4318".into(),
            service_name: env!("CARGO_PKG_NAME").into(),
            sample_ratio: 1.0,
        }
    }
}

impl TelemetryConfig {
    pub fn from_env() -> Result<Self> {
        Self::from_vars(|k| std::env::var(k).ok())
    }

    /// Strict like the rest of the configuration: a malformed value stops
    /// startup instead of silently leaving telemetry off or misconfigured.
    fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let var = |k: &str| {
            var(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let flag = |k: &str| -> Result<Option<bool>> {
            match var(k).map(|v| v.to_ascii_lowercase()).as_deref() {
                None => Ok(None),
                Some("true" | "1") => Ok(Some(true)),
                Some("false" | "0") => Ok(Some(false)),
                Some(v) => bail!("{k}: {v:?} is not true or false"),
            }
        };
        let d = Self::default();
        let sdk_disabled = flag("OTEL_SDK_DISABLED")?.unwrap_or(false);
        let enabled = flag("SECRETD_TELEMETRY_ENABLED")?.unwrap_or(false) && !sdk_disabled;
        let sample_ratio = match var("SECRETD_TELEMETRY_SAMPLE_RATIO") {
            None => d.sample_ratio,
            Some(v) => {
                let r: f64 = v
                    .parse()
                    .ok()
                    .filter(|r| (0.0..=1.0).contains(r))
                    .with_context(|| {
                        format!("SECRETD_TELEMETRY_SAMPLE_RATIO: {v:?} is not between 0.0 and 1.0")
                    })?;
                r
            }
        };
        Ok(Self {
            enabled,
            otlp_endpoint: var("SECRETD_TELEMETRY_OTLP_ENDPOINT")
                .or_else(|| var("OTEL_EXPORTER_OTLP_ENDPOINT"))
                .unwrap_or(d.otlp_endpoint),
            service_name: var("SECRETD_TELEMETRY_SERVICE_NAME")
                .or_else(|| var("OTEL_SERVICE_NAME"))
                .unwrap_or(d.service_name),
            sample_ratio,
        })
    }
}

impl Config {
    pub fn from_env() -> Result<Self> {
        // JWT signing secret — required, no default. A weak or guessable secret
        // lets anyone forge session tokens, so refuse to start without a strong one.
        let jwt_secret = std::env::var("SECRETD_JWT_SECRET").context(
            "SECRETD_JWT_SECRET is not set — refusing to start without an explicit JWT signing secret \
             (generate one with `openssl rand -base64 48`)",
        )?;
        if jwt_secret.len() < MIN_JWT_SECRET_LEN {
            bail!(
                "SECRETD_JWT_SECRET is too short ({} chars) — use at least {} characters of entropy",
                jwt_secret.len(),
                MIN_JWT_SECRET_LEN
            );
        }
        if jwt_secret == "change-me-in-production" {
            bail!("SECRETD_JWT_SECRET is still the example value — set a unique random secret");
        }

        // Dev root token — opt-in only. There is intentionally NO default: in
        // production the field stays `None` so there is no publicly-known master
        // token. When set, it must still be strong and must not be the docs value.
        let dev_root_token = match std::env::var("SECRETD_DEV_ROOT_TOKEN") {
            Ok(t) if !t.is_empty() => {
                if t == "dev-root-token" {
                    bail!(
                        "SECRETD_DEV_ROOT_TOKEN is set to the example value 'dev-root-token' — \
                         use a long random token, or unset it to disable the dev root token entirely"
                    );
                }
                if t.len() < MIN_DEV_TOKEN_LEN {
                    bail!(
                        "SECRETD_DEV_ROOT_TOKEN is too short ({} chars) — use at least {} random \
                         characters, or unset it to disable the dev root token",
                        t.len(),
                        MIN_DEV_TOKEN_LEN
                    );
                }
                Some(t)
            }
            // Unset or empty → disabled. Fail closed: no backdoor token.
            _ => None,
        };

        // Set-but-empty counts as unset (Compose passes unset variables through empty).
        let non_empty = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let rp_origin = non_empty("SECRETD_RP_ORIGIN");
        let cors_origins = match non_empty("SECRETD_CORS_ORIGINS") {
            Some(raw) => parse_cors_origins(&raw)?,
            None => Vec::new(),
        };
        let oidc: Vec<OidcConfig> = kith_from_env(rp_origin.as_deref())?.into_iter().collect();

        Ok(Self {
            listen_addr: std::env::var("SECRETD_LISTEN").unwrap_or_else(|_| "0.0.0.0:8200".into()),
            database_url: std::env::var("DATABASE_URL").context("DATABASE_URL not set")?,
            dev_root_token,
            jwt_secret,
            auth: AuthConfig {
                // SECRETD_AUTH_EMAIL=true enables email login
                email: std::env::var("SECRETD_AUTH_EMAIL")
                    .map(|v| v == "true" || v == "1")
                    .unwrap_or(false),
                ldap: None, // configured via TOML only (too many fields for env)
                oidc,
                rp_id: non_empty("SECRETD_RP_ID"),
                rp_origin,
            },
            cors_origins,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_cors_origins, parse_role_map, TelemetryConfig};

    fn telemetry(vars: &[(&str, &str)]) -> anyhow::Result<TelemetryConfig> {
        TelemetryConfig::from_vars(|k| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        })
    }

    #[test]
    fn telemetry_is_off_by_default_and_reads_standard_vars() {
        let d = telemetry(&[]).unwrap();
        assert_eq!(d, TelemetryConfig::default());
        assert!(!d.enabled);
        assert_eq!(d.service_name, "opensourcepasswordmanager");

        let t = telemetry(&[
            ("SECRETD_TELEMETRY_ENABLED", "true"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318"),
            ("OTEL_SERVICE_NAME", "secretd-prod"),
            ("SECRETD_TELEMETRY_SAMPLE_RATIO", "0.25"),
        ])
        .unwrap();
        assert!(t.enabled);
        assert_eq!(t.otlp_endpoint, "http://collector:4318");
        assert_eq!(t.service_name, "secretd-prod");
        assert_eq!(t.sample_ratio, 0.25);

        // The secretd-specific names win over the standard ones.
        let t = telemetry(&[
            ("SECRETD_TELEMETRY_OTLP_ENDPOINT", "http://a:4318"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://b:4318"),
        ])
        .unwrap();
        assert_eq!(t.otlp_endpoint, "http://a:4318");

        // OTEL_SDK_DISABLED turns it off whatever else says.
        let t = telemetry(&[
            ("SECRETD_TELEMETRY_ENABLED", "1"),
            ("OTEL_SDK_DISABLED", "true"),
        ])
        .unwrap();
        assert!(!t.enabled);

        for bad in [
            ("SECRETD_TELEMETRY_ENABLED", "yes"),
            ("SECRETD_TELEMETRY_SAMPLE_RATIO", "1.5"),
            ("SECRETD_TELEMETRY_SAMPLE_RATIO", "half"),
        ] {
            assert!(telemetry(&[bad]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn cors_origins_are_exact_origins() {
        assert_eq!(
            parse_cors_origins("https://a.example, http://localhost:5173/ ,").unwrap(),
            ["https://a.example", "http://localhost:5173"]
        );
        assert!(parse_cors_origins("").unwrap().is_empty());
        for bad in [
            "*",
            "a.example",
            "https://a.example/app",
            "https://*.example",
            "https://u:p@a.example",
            "ftp://a.example",
            "https://a.example?x=1",
        ] {
            assert!(parse_cors_origins(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn role_map_is_strict() {
        let map = parse_role_map("god=owner, staff = reader").unwrap();
        assert_eq!(
            map,
            [
                ("god".to_string(), "owner".to_string()),
                ("staff".to_string(), "reader".to_string())
            ]
        );
        for bad in ["god", "=owner", "god=root", "god=owner,", ""] {
            assert!(parse_role_map(bad).is_err(), "{bad:?}");
        }
    }
}
