//! Minimal Vault-style path policies for the KV API.
//!
//! A token carries a list of policy strings. Each is either a built-in name or
//! an inline rule `"<caps> <path-glob>"`, e.g. `"read,list secret/app/*"`.
//!
//! Built-ins:
//! - `root` / `owner` / `admin` / `sudo` — every capability on every path
//! - `developer` — read, list, create, update, delete (no destroy)
//! - `reader` / `read-only` — read, list
//! - `default` — read, list (least privilege; the fallback for new child tokens)
//! - `deny` — nothing
//!
//! No policies at all grants nothing.
//!
//! Globs support a trailing `*` (prefix match) or `*` alone (match anything).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Capability {
    Read,
    Create,
    Update,
    Delete,
    List,
    Destroy,
}

impl Capability {
    /// The capability's name as policies and the audit log spell it.
    pub fn name(self) -> &'static str {
        match self {
            Capability::Read => "read",
            Capability::Create => "create",
            Capability::Update => "update",
            Capability::Delete => "delete",
            Capability::List => "list",
            Capability::Destroy => "destroy",
        }
    }

    fn parse(s: &str) -> Option<Capability> {
        match s.trim() {
            "read" => Some(Capability::Read),
            "create" => Some(Capability::Create),
            "update" | "write" => Some(Capability::Update),
            "delete" => Some(Capability::Delete),
            "list" => Some(Capability::List),
            "destroy" => Some(Capability::Destroy),
            _ => None,
        }
    }
}

/// The capability named `s` (`write` is `update`), or `None` for an unknown name.
pub fn parse_capability(s: &str) -> Option<Capability> {
    Capability::parse(s)
}

/// True if any of `policies` grants `cap` on `path`.
pub fn allows(policies: &[String], path: &str, cap: Capability) -> bool {
    policies.iter().any(|p| policy_allows(p, path, cap))
}

/// True if the policy set is root-equivalent (may delegate any policy).
pub fn is_root(policies: &[String]) -> bool {
    policies
        .iter()
        .any(|p| matches!(p.trim(), "root" | "owner" | "admin" | "sudo"))
}

/// True if a token holding `parent` may create a child holding `requested`: the
/// child could then do nothing the parent cannot. Anything unclear is refused.
pub fn can_delegate(parent: &[String], requested: &str) -> bool {
    let wanted = requested.trim();
    if parent.iter().any(|p| p.trim() == wanted) {
        return true;
    }
    // `owner` is more than a path policy: the native API reads a token's policies as
    // its roles, and only an owner may grant or take away the owner role or manage
    // owner keys. Every root-equivalent token may otherwise delegate anything, so
    // without this an `admin` (or a `root` child an admin made) could mint itself
    // an `owner` token.
    if wanted == "owner" {
        return false;
    }
    if is_root(parent) {
        return true;
    }
    match wanted {
        "deny" => !parent.is_empty(),
        // Also opens namespace listing, which no set of path rules does.
        "reader" | "read-only" | "readonly" | "default" => covers_default(parent),
        _ => split_rule(wanted).is_some_and(|(caps, glob)| {
            // Every capability asked for must be a real one (a typo is refused) and
            // held on every path the requested glob can match.
            caps.split(',').all(|c| {
                Capability::parse(c)
                    .is_some_and(|cap| parent.iter().any(|p| policy_covers(p, cap, glob)))
            })
        }),
    }
}

/// True if `policy` grants `cap` on every path `glob` matches.
fn policy_covers(policy: &str, cap: Capability, glob: &str) -> bool {
    match split_rule(policy.trim()) {
        Some((_, own)) => {
            // `policy_allows` on the rule's own glob checks just the capability.
            policy_allows(policy, own.strip_suffix('*').unwrap_or(own), cap)
                && glob_covers(own, glob)
        }
        // A built-in (or something meaningless, which grants nothing): no path part.
        None => policy_allows(policy, "", cap),
    }
}

/// True if every path matched by `inner` is also matched by `outer`.
fn glob_covers(outer: &str, inner: &str) -> bool {
    match outer.strip_suffix('*') {
        Some(prefix) => inner.strip_suffix('*').unwrap_or(inner).starts_with(prefix),
        None => outer == inner,
    }
}

/// Split an inline rule `"<caps> <path-glob>"`; `None` for anything else.
fn split_rule(policy: &str) -> Option<(&str, &str)> {
    let (caps, glob) = policy.split_once(char::is_whitespace)?;
    let glob = glob.trim();
    (!glob.is_empty()).then_some((caps, glob))
}

/// True if the policy set holds a built-in that already reads every path, so
/// handing a child the `default` policy cannot widen its access.
pub fn covers_default(policies: &[String]) -> bool {
    is_root(policies)
        || policies.iter().any(|p| {
            matches!(
                p.trim(),
                "developer" | "reader" | "read-only" | "readonly" | "default"
            )
        })
}

fn policy_allows(policy: &str, path: &str, cap: Capability) -> bool {
    let p = policy.trim();
    match p {
        "root" | "owner" | "admin" | "sudo" => true,
        "developer" => !matches!(cap, Capability::Destroy),
        "reader" | "read-only" | "readonly" | "default" => {
            matches!(cap, Capability::Read | Capability::List)
        }
        "deny" | "" => false,
        _ => {
            // Inline rule: "caps glob", e.g. "read,list,update secret/app/*"
            let Some((caps, glob)) = split_rule(p) else {
                return false;
            };
            let cap_ok = caps
                .split(',')
                .filter_map(Capability::parse)
                .any(|c| c == cap);
            cap_ok && glob_match(glob, path)
        }
    }
}

fn glob_match(glob: &str, path: &str) -> bool {
    if glob == "*" {
        return true;
    }
    if let Some(prefix) = glob.strip_suffix('*') {
        return path.starts_with(prefix);
    }
    glob == path
}

#[cfg(test)]
mod tests {
    use super::Capability::*;
    use super::*;

    #[test]
    fn root_allows_everything() {
        let p = vec!["root".to_string()];
        assert!(allows(&p, "secret/app/db", Destroy));
        assert!(is_root(&p));
    }

    #[test]
    fn reader_is_read_only() {
        let p = vec!["reader".to_string()];
        assert!(allows(&p, "secret/x", Read));
        assert!(allows(&p, "secret/x", List));
        assert!(!allows(&p, "secret/x", Update));
        assert!(!allows(&p, "secret/x", Delete));
        assert!(!is_root(&p));
    }

    #[test]
    fn developer_cannot_destroy() {
        let p = vec!["developer".to_string()];
        assert!(allows(&p, "secret/x", Update));
        assert!(allows(&p, "secret/x", Delete));
        assert!(!allows(&p, "secret/x", Destroy));
    }

    #[test]
    fn inline_rule_scopes_by_path_and_cap() {
        let p = vec!["read,list,update secret/app/*".to_string()];
        assert!(allows(&p, "secret/app/db", Read));
        assert!(allows(&p, "secret/app/db", Update));
        assert!(!allows(&p, "secret/app/db", Destroy));
        assert!(!allows(&p, "secret/other/x", Read)); // outside the glob
    }

    #[test]
    fn only_broad_readers_cover_default() {
        for p in ["root", "owner", "developer", "reader", "default"] {
            assert!(covers_default(&[p.into()]), "{p}");
        }
        for p in ["deny", "read secret/app/*", "read,list *", "unknown"] {
            assert!(!covers_default(&[p.into()]), "{p}");
        }
        assert!(!covers_default(&[]));
    }

    #[test]
    fn delegation_never_exceeds_the_parent() {
        // Whatever may be delegated, the child holds no capability on any path that
        // its parent lacks.
        let policies = [
            "developer",
            "reader",
            "deny",
            "",
            "read *",
            "read secret/*",
            "read,update secret/a*",
            "read,update,destroy secret/a/b",
            "list secret/a",
            "delete secret/a/*",
            "bogus",
            "read",
            "read, list secret/a",
        ];
        let paths = [
            "",
            "x",
            "secret/",
            "secret/a",
            "secret/a/",
            "secret/a/b",
            "secret/ab",
        ];
        let caps = [Read, Create, Update, Delete, List, Destroy];
        for a in policies {
            for b in policies {
                let parent = vec![a.to_string(), b.to_string()];
                for wanted in policies {
                    if !can_delegate(&parent, wanted) {
                        continue;
                    }
                    for path in paths {
                        for cap in caps {
                            assert!(
                                !allows(&[wanted.to_string()], path, cap)
                                    || allows(&parent, path, cap),
                                "{parent:?} -> {wanted:?} gains {cap:?} on {path:?}"
                            );
                        }
                    }
                }
            }
        }
        assert!(!can_delegate(&[], "deny"));
    }

    #[test]
    fn only_an_owner_can_delegate_owner() {
        assert!(can_delegate(&["owner".into()], "owner"));
        for parent in ["admin", "root", "sudo", "developer"] {
            assert!(!can_delegate(&[parent.into()], "owner"), "{parent}");
            assert!(!can_delegate(&[parent.into()], " owner "), "{parent}");
        }
        // Admins may still hand on every other policy, their own included.
        assert!(can_delegate(&["admin".into()], "admin"));
        assert!(can_delegate(&["admin".into()], "root"));
        assert!(can_delegate(&["admin".into()], "destroy secret/*"));
    }

    #[test]
    fn deny_and_default() {
        assert!(!allows(&["deny".into()], "secret/x", Read));
        assert!(allows(&["default".into()], "secret/x", Read));
        assert!(!allows(&["default".into()], "secret/x", Update));
    }
}
