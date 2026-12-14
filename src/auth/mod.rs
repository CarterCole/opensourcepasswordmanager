pub mod apikey;
pub mod email;
pub mod grants;
pub mod keyscope;
pub mod kith;
pub mod manager;
pub mod oidc;
pub mod passkey;
pub mod password_hash;
pub mod policy;
pub mod provider;
pub mod rbac;
pub mod session;
pub mod totp;

pub use apikey::ApiKeyService;
pub use keyscope::KeyScope;
pub use manager::AuthManager;
pub use oidc::OidcService;
pub use passkey::PasskeyService;
pub use session::{Claims, SessionService};
pub use totp::{BackupCodes, TotpService};

/// Compare two secrets in time that depends only on their lengths, so a caller
/// cannot find a token byte by byte from how long a refusal takes.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
