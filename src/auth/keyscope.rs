//! API key scopes: limits on what a key may do, beneath what its role allows.
//!
//! A key is created with a role and, optionally, a list of scopes. Scopes only ever
//! narrow the key: anything a scoped key can do, the same key without scopes could
//! do too. A key created without scopes behaves exactly as keys always have: its
//! role is its policy everywhere.
//!
//! Each scope is one of:
//!
//! - `"<caps> <path-glob>"`, a path rule as in [`crate::auth::policy`], such as
//!   `"read,list secret/app/*"`. With at least one of these, the key reaches only
//!   the secrets they name, with only those capabilities, on every secrets API.
//!   Each rule must be within the key's role (as `auth/token/create` checks).
//! - `"namespace:<path>"` confines the key to that namespace and the ones below it,
//!   the way a token issued in a namespace is confined. At most one.
//! - `"wallet:<uuid>"` lets an `owner` or `admin` key manage that wallet (read it,
//!   grant and revoke its use by Kith agents, read its signatures, archive it, and
//!   for an owner key export it) and no other.
//!
//! A key that has any scope at all (a *scoped* key) holds only what its scopes give:
//! - no path rule: it reaches no secrets;
//! - no wallet scope: it manages no wallets;
//! - it can never manage API keys, users, roles or seed phrases, and cannot create
//!   wallets, because none of those can be confined to a path or a wallet.
//!
//! Stored scopes are parsed again whenever the key is used; anything that does not
//! parse leaves the key with nothing (fail closed).

use uuid::Uuid;

use super::policy;

/// Most scopes one key may carry.
pub const MAX_SCOPES: usize = 64;
/// Longest single scope string.
pub const MAX_SCOPE_LEN: usize = 512;

const NAMESPACE_PREFIX: &str = "namespace:";
const WALLET_PREFIX: &str = "wallet:";

/// What a key's scopes allow. [`KeyScope::Unrestricted`] for a key without scopes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum KeyScope {
    /// No scopes: the role governs, as for every key made before scopes existed.
    #[default]
    Unrestricted,
    /// Only what is listed.
    Restricted {
        /// Path rules, in their canonical form (`"read,list secret/app/*"`).
        paths: Vec<String>,
        /// The namespace the key is confined to ("" = root, i.e. not confined).
        namespace: String,
        /// Wallets the key may manage.
        wallets: Vec<Uuid>,
    },
}

impl KeyScope {
    /// A scoped key that may do nothing: what a stored scope list that no longer
    /// parses turns into.
    pub fn nothing() -> Self {
        KeyScope::Restricted {
            paths: vec![],
            namespace: String::new(),
            wallets: vec![],
        }
    }

    pub fn is_restricted(&self) -> bool {
        matches!(self, KeyScope::Restricted { .. })
    }

    /// The policies the key carries on the secrets APIs, given its role.
    ///
    /// Unscoped: the role. Scoped: the path rules that the role covers (all of them,
    /// since that is checked when the key is made; checked again here so that a
    /// stored rule wider than the role can never take effect).
    pub fn policies(&self, role: Option<&str>) -> Vec<String> {
        let role: Vec<String> = role.map(str::to_string).into_iter().collect();
        match self {
            KeyScope::Unrestricted => role,
            KeyScope::Restricted { paths, .. } => paths
                .iter()
                .filter(|p| policy::can_delegate(&role, p))
                .cloned()
                .collect(),
        }
    }

    /// The namespace the key is confined to ("" = none).
    pub fn namespace(&self) -> &str {
        match self {
            KeyScope::Unrestricted => "",
            KeyScope::Restricted { namespace, .. } => namespace,
        }
    }

    /// True if the key may manage the wallet `id` (its role permitting).
    pub fn allows_wallet(&self, id: Uuid) -> bool {
        match self {
            KeyScope::Unrestricted => true,
            KeyScope::Restricted { wallets, .. } => wallets.contains(&id),
        }
    }

    /// True if the key may use the wallet administration API at all.
    pub fn may_manage_wallets(&self) -> bool {
        match self {
            KeyScope::Unrestricted => true,
            KeyScope::Restricted { wallets, .. } => !wallets.is_empty(),
        }
    }

    /// The scopes as stored and shown: canonical strings, in a stable order.
    pub fn to_strings(&self) -> Vec<String> {
        match self {
            KeyScope::Unrestricted => vec![],
            KeyScope::Restricted {
                paths,
                namespace,
                wallets,
            } => {
                let mut out = paths.clone();
                if !namespace.is_empty() {
                    out.push(format!("{NAMESPACE_PREFIX}{namespace}"));
                }
                out.extend(wallets.iter().map(|w| format!("{WALLET_PREFIX}{w}")));
                out
            }
        }
    }

    /// Parse stored scopes. An empty list is [`KeyScope::Unrestricted`]; a list that
    /// does not parse is [`KeyScope::nothing`].
    pub fn from_stored(scopes: &[String]) -> Self {
        if scopes.is_empty() {
            return KeyScope::Unrestricted;
        }
        Self::parse(scopes).unwrap_or_else(|_| Self::nothing())
    }

    /// Parse scopes as asked for when a key is created. Only syntax is checked here;
    /// see [`KeyScope::check_against_role`] for whether the role permits them.
    pub fn parse(scopes: &[String]) -> Result<Self, String> {
        if scopes.is_empty() {
            return Ok(KeyScope::Unrestricted);
        }
        if scopes.len() > MAX_SCOPES {
            return Err(format!("too many scopes: at most {MAX_SCOPES}"));
        }
        let mut paths: Vec<String> = vec![];
        let mut namespace: Option<String> = None;
        let mut wallets: Vec<Uuid> = vec![];
        for raw in scopes {
            if raw.len() > MAX_SCOPE_LEN {
                return Err(format!("scope too long: at most {MAX_SCOPE_LEN} bytes"));
            }
            let s = raw.trim();
            if let Some(ns) = s.strip_prefix(NAMESPACE_PREFIX) {
                let ns = crate::api::vault::auth::normalize_ns(ns);
                if ns.is_empty() || ns.chars().any(char::is_whitespace) {
                    return Err(format!("invalid namespace scope: {s:?}"));
                }
                if namespace.as_ref().is_some_and(|n| *n != ns) {
                    return Err("at most one namespace scope".into());
                }
                namespace = Some(ns);
            } else if let Some(id) = s.strip_prefix(WALLET_PREFIX) {
                let id = Uuid::parse_str(id.trim())
                    .map_err(|_| format!("invalid wallet scope: {s:?} (use wallet:<id>)"))?;
                if !wallets.contains(&id) {
                    wallets.push(id);
                }
            } else {
                let rule = canonical_rule(s).ok_or_else(|| {
                    format!(
                        "invalid scope: {s:?} (use \"<caps> <path>\" such as \
                         \"read,list secret/app/*\", \"namespace:<path>\" or \"wallet:<id>\")"
                    )
                })?;
                if !paths.contains(&rule) {
                    paths.push(rule);
                }
            }
        }
        Ok(KeyScope::Restricted {
            paths,
            namespace: namespace.unwrap_or_default(),
            wallets,
        })
    }

    /// Refuse scopes the role does not permit, so that a key is never created
    /// promising access it does not have: a path rule must be within the role, and
    /// a wallet scope needs `owner` or `admin`.
    pub fn check_against_role(&self, role: Option<&str>) -> Result<(), String> {
        let KeyScope::Restricted { paths, wallets, .. } = self else {
            return Ok(());
        };
        let held: Vec<String> = role.map(str::to_string).into_iter().collect();
        if let Some(wider) = paths.iter().find(|p| !policy::can_delegate(&held, p)) {
            return Err(format!(
                "scope {wider:?} goes beyond the key's role ({})",
                role.unwrap_or("none")
            ));
        }
        if !wallets.is_empty() && !super::rbac::RbacService::is_admin(&held) {
            return Err("a wallet scope needs the owner or admin role".into());
        }
        Ok(())
    }
}

/// A path rule in canonical form (`"read,list secret/app/*"`), or `None` if `s`
/// is not one: every capability known, a single glob with no spaces and `*` only
/// at the end. Built-in policy names are not path rules.
fn canonical_rule(s: &str) -> Option<String> {
    let (caps, glob) = s.split_once(char::is_whitespace)?;
    let glob = glob.trim();
    if glob.is_empty()
        || glob.chars().any(char::is_whitespace)
        || glob.trim_end_matches('*').contains('*')
        || glob.ends_with("**")
    {
        return None;
    }
    let mut out: Vec<&str> = vec![];
    for c in caps.split(',') {
        let c = c.trim();
        policy::parse_capability(c)?;
        let c = if c == "write" { "update" } else { c };
        if !out.contains(&c) {
            out.push(c);
        }
    }
    Some(format!("{} {glob}", out.join(",")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::policy::{allows, Capability};

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn no_scopes_is_the_role() {
        let s = KeyScope::parse(&[]).unwrap();
        assert_eq!(s, KeyScope::Unrestricted);
        assert_eq!(s.policies(Some("developer")), v(&["developer"]));
        assert!(s.policies(None).is_empty());
        assert!(s.allows_wallet(Uuid::new_v4()));
        assert_eq!(s.namespace(), "");
    }

    #[test]
    fn path_rules_replace_the_role() {
        let s = KeyScope::parse(&v(&["read,list secret/app/*"])).unwrap();
        assert!(s.check_against_role(Some("developer")).is_ok());
        let p = s.policies(Some("developer"));
        assert_eq!(p, v(&["read,list secret/app/*"]));
        assert!(allows(&p, "secret/app/db", Capability::Read));
        assert!(!allows(&p, "secret/app/db", Capability::Update));
        assert!(!allows(&p, "secret/other", Capability::Read));
        assert!(!s.may_manage_wallets());
    }

    #[test]
    fn rules_are_canonical() {
        let s = KeyScope::parse(&v(&[
            "  write,read  secret/a/* ",
            "update,read secret/a/*",
            "namespace:/team/x/",
        ]))
        .unwrap();
        assert_eq!(
            s.to_strings(),
            v(&["update,read secret/a/*", "namespace:team/x"])
        );
        assert_eq!(s.namespace(), "team/x");
    }

    #[test]
    fn scopes_cannot_exceed_the_role() {
        let s = KeyScope::parse(&v(&["read,update secret/x"])).unwrap();
        assert!(s.check_against_role(Some("reader")).is_err());
        assert!(s.check_against_role(None).is_err());
        assert!(s.check_against_role(Some("developer")).is_ok());
        assert!(s.check_against_role(Some("admin")).is_ok());
        // Even if one were stored, it would not take effect.
        assert!(s.policies(Some("reader")).is_empty());
        let d = KeyScope::parse(&v(&["destroy secret/*"])).unwrap();
        assert!(d.check_against_role(Some("developer")).is_err());
    }

    #[test]
    fn wallet_scopes_need_an_admin_role() {
        let w = Uuid::new_v4();
        let s = KeyScope::parse(&v(&[&format!("wallet:{w}")])).unwrap();
        assert!(s.check_against_role(Some("developer")).is_err());
        assert!(s.check_against_role(Some("admin")).is_ok());
        assert!(s.allows_wallet(w));
        assert!(!s.allows_wallet(Uuid::new_v4()));
        assert!(s.may_manage_wallets());
        // A wallet-only key reaches no secrets, even with the admin role.
        assert!(s.policies(Some("admin")).is_empty());
    }

    #[test]
    fn nonsense_is_refused() {
        for bad in [
            "secrets:read",
            "admin",
            "reader",
            "deny",
            "root",
            "read",
            "read secret/a b",
            "fly secret/*",
            "read secret/*/x",
            "read secret/**",
            "wallet:nope",
            "namespace:",
            "namespace:/",
            "",
        ] {
            assert!(KeyScope::parse(&v(&[bad])).is_err(), "{bad:?} accepted");
        }
        assert!(KeyScope::parse(&v(&["namespace:a", "namespace:b"])).is_err());
        assert!(KeyScope::parse(&vec!["read secret/x".to_string(); MAX_SCOPES + 1]).is_err());
    }

    #[test]
    fn stored_garbage_grants_nothing() {
        let s = KeyScope::from_stored(&v(&["secrets:read"]));
        assert!(s.is_restricted());
        assert!(s.policies(Some("owner")).is_empty());
        assert!(!s.may_manage_wallets());
        assert_eq!(KeyScope::from_stored(&[]), KeyScope::Unrestricted);
    }
}
