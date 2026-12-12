//! Folder permissions inside an org, and each person's personal scope.
//!
//! A *grant* gives a user, or a group from the identity provider, some
//! capabilities on a folder: a path glob such as `secret/finance/*`. A person's
//! *personal scope* is `secret/personal/<their user id>/…`, which only they reach.
//!
//! Grants and the personal rule become ordinary policy strings on the person's
//! session at sign-in, so `auth::policy` enforces them unchanged. Changing a grant
//! ends the sessions it applies to at once (see `cut_off`), so each person signs in
//! again and gets the grants they now hold.

use anyhow::Result;
use sqlx::{PgPool, Row};
use uuid::Uuid;

/// Where personal secrets live. Each person owns `secret/personal/<user id>/…`.
pub const PERSONAL_ROOT: &str = "secret/personal";

/// Every capability a grant may name, in the words the policy engine reads.
pub const CAPABILITIES: &[&str] = &["read", "list", "create", "update", "delete", "destroy"];

/// The rule that gives a person full use of their own personal scope.
pub fn personal_rule(user_id: Uuid) -> String {
    format!("{} {PERSONAL_ROOT}/{user_id}/*", CAPABILITIES.join(","))
}

/// The policy rules that grants give a person: those naming the user and those
/// naming any of their identity-provider groups. The personal rule is separate.
pub async fn grant_rules(
    pool: &PgPool,
    org_id: Uuid,
    user_id: Uuid,
    groups: &[String],
) -> Result<Vec<String>> {
    let rows = sqlx::query(
        "SELECT capabilities, path FROM folder_grants
         WHERE org_id = $1
           AND ((principal_kind = 'user' AND principal = $2)
                OR (principal_kind = 'group' AND principal = ANY($3)))
         ORDER BY path, capabilities",
    )
    .bind(org_id)
    .bind(user_id.to_string())
    .bind(groups.to_vec())
    .fetch_all(pool)
    .await?;
    let mut rules: Vec<String> = rows
        .iter()
        .map(|r| {
            format!(
                "{} {}",
                r.get::<String, _>("capabilities"),
                r.get::<String, _>("path")
            )
        })
        .collect();
    rules.sort();
    rules.dedup();
    Ok(rules)
}

/// True if any of these groups holds a grant. Lets a member with no mapped secretd
/// role sign in when their group has been given folders.
pub async fn any_group_granted(pool: &PgPool, groups: &[String]) -> Result<bool> {
    if groups.is_empty() {
        return Ok(false);
    }
    let found: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM folder_grants WHERE principal_kind = 'group' AND principal = ANY($1) LIMIT 1",
    )
    .bind(groups.to_vec())
    .fetch_optional(pool)
    .await?;
    Ok(found.is_some())
}

/// Record the Kith groups a person signed in with, replacing the last list. A group
/// the provider dropped stops counting at this sign-in.
pub async fn record_groups(pool: &PgPool, user_id: Uuid, groups: &[String]) -> Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM user_groups WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO user_groups (user_id, group_name)
         SELECT $1, g FROM unnest($2::text[]) AS g
         ON CONFLICT DO NOTHING",
    )
    .bind(user_id)
    .bind(groups.to_vec())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The people a grant applies to right now: the user itself, or everyone in the org
/// who last signed in with the group.
pub async fn holders(
    pool: &PgPool,
    org_id: Uuid,
    principal_kind: &str,
    principal: &str,
) -> Result<Vec<Uuid>> {
    let ids = if principal_kind == "user" {
        sqlx::query_scalar("SELECT id FROM users WHERE id::text = $1 AND org_id = $2")
            .bind(principal)
            .bind(org_id)
            .fetch_all(pool)
            .await?
    } else {
        sqlx::query_scalar(
            "SELECT ug.user_id FROM user_groups ug
             JOIN users u ON u.id = ug.user_id
             WHERE ug.group_name = $1 AND u.org_id = $2",
        )
        .bind(principal)
        .bind(org_id)
        .fetch_all(pool)
        .await?
    };
    Ok(ids)
}

/// End every session and token these people hold, from now. They sign in again and
/// get the grants they still have.
pub async fn cut_off(pool: &PgPool, user_ids: &[Uuid]) -> Result<()> {
    if user_ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO session_cutoffs (user_id, valid_after)
         SELECT u, NOW() FROM unnest($1::uuid[]) AS u
         ON CONFLICT (user_id) DO UPDATE SET valid_after = EXCLUDED.valid_after",
    )
    .bind(user_ids.to_vec())
    .execute(pool)
    .await?;
    Ok(())
}

/// Check a grant's path. It must name a folder under a mount (`secret/finance/*`),
/// use plain segments, and stay out of the personal scope. Returns the path as stored.
pub fn validate_path(raw: &str) -> Result<String, String> {
    let path = raw.trim();
    let segs: Vec<&str> = path.split('/').collect();
    if segs.len() < 2 || segs.iter().any(|s| s.is_empty()) {
        return Err("path must name a folder, e.g. secret/finance/*".into());
    }
    let last = segs.len() - 1;
    for (i, seg) in segs.iter().enumerate() {
        let glob_end = i == last && *seg == "*";
        let plain = !seg.chars().all(|c| c == '.')
            && seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        if !glob_end && !plain {
            return Err(format!("bad path segment {seg:?}"));
        }
    }
    if segs[1] == "personal" {
        return Err("the personal scope cannot be granted; it belongs to each person".into());
    }
    Ok(path.to_string())
}

/// Check a grant's capabilities. Returns them comma-separated in a fixed order.
pub fn validate_capabilities(raw: &[String]) -> Result<String, String> {
    let mut caps: Vec<&str> = Vec::new();
    for c in raw {
        let c = c.trim();
        if !CAPABILITIES.contains(&c) {
            return Err(format!("unknown capability {c:?}"));
        }
        if !caps.contains(&c) {
            caps.push(c);
        }
    }
    if caps.is_empty() {
        return Err("name at least one capability".into());
    }
    caps.sort_by_key(|c| CAPABILITIES.iter().position(|k| k == c));
    Ok(caps.join(","))
}

/// Check a grant's principal. Returns (kind, principal) as stored: a user id in
/// canonical form, or a group name as the identity provider sends it.
pub fn validate_principal(kind: &str, raw: &str) -> Result<(String, String), String> {
    let value = raw.trim();
    match kind {
        "user" => Uuid::parse_str(value)
            .map(|u| ("user".to_string(), u.to_string()))
            .map_err(|_| "a user principal must be a user id".to_string()),
        "group" => {
            let ok = !value.is_empty()
                && value.len() <= 200
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/'));
            if ok {
                Ok(("group".to_string(), value.to_string()))
            } else {
                Err("a group principal must be the group name the provider sends".into())
            }
        }
        _ => Err("principal_kind must be \"user\" or \"group\"".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::policy::{allows, Capability};

    fn caps(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn personal_rule_covers_only_its_owner() {
        let me = Uuid::new_v4();
        let other = Uuid::new_v4();
        let rules = vec![personal_rule(me)];
        assert!(allows(
            &rules,
            &format!("secret/personal/{me}/db"),
            Capability::Read
        ));
        assert!(allows(
            &rules,
            &format!("secret/personal/{me}/db"),
            Capability::Destroy
        ));
        assert!(!allows(
            &rules,
            &format!("secret/personal/{other}/db"),
            Capability::Read
        ));
        assert!(!allows(&rules, "secret/finance/db", Capability::Read));
    }

    #[test]
    fn paths_must_name_a_folder_under_a_mount() {
        assert_eq!(
            validate_path(" secret/finance/* ").unwrap(),
            "secret/finance/*"
        );
        assert_eq!(
            validate_path("secret/finance/db").unwrap(),
            "secret/finance/db"
        );
        assert_eq!(validate_path("secret/*").unwrap(), "secret/*");
        for bad in [
            "",
            "secret",
            "*",
            "secret//x",
            "secret/../x",
            "secret/a b/*",
            "secret/a*/x",
            "secret/*/x",
            "secret/x,y/*",
        ] {
            assert!(validate_path(bad).is_err(), "{bad:?} should be refused");
        }
    }

    #[test]
    fn the_personal_scope_cannot_be_granted() {
        assert!(validate_path("secret/personal/*").is_err());
        assert!(validate_path("secret/personal/abc/*").is_err());
    }

    #[test]
    fn capabilities_are_checked_and_ordered() {
        assert_eq!(
            validate_capabilities(&caps(&["list", "read", "read"])).unwrap(),
            "read,list"
        );
        assert!(validate_capabilities(&caps(&[])).is_err());
        assert!(validate_capabilities(&caps(&["write"])).is_err());
        assert!(validate_capabilities(&caps(&["read,list"])).is_err());
    }

    #[test]
    fn principals_are_users_or_provider_groups() {
        let u = Uuid::new_v4();
        assert_eq!(
            validate_principal("user", &u.to_string().to_uppercase()).unwrap(),
            ("user".to_string(), u.to_string())
        );
        assert!(validate_principal("user", "finance").is_err());
        assert_eq!(
            validate_principal("group", " finance ").unwrap(),
            ("group".to_string(), "finance".to_string())
        );
        assert!(validate_principal("group", "two words").is_err());
        assert!(validate_principal("group", "").is_err());
        assert!(validate_principal("role", "owner").is_err());
    }
}
