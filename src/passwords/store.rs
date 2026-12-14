//! Writing logins into the KV store, one secret per site and username.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use super::Login;
use crate::core::SecretStore;

/// What to do with a login that is already stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OnExisting {
    /// Write the new username, password, notes and TOTP over the stored ones (as
    /// a new version; the old one stays in the history). Fields the import leaves
    /// empty keep their value, and a stored title and URL are kept.
    #[default]
    Update,
    /// Leave a stored login as it is.
    Keep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Created,
    Updated,
    Unchanged,
    /// Stored already, and kept as it was ([`OnExisting::Keep`]).
    Kept,
    Failed,
    /// Removed by a sync because it is gone from the source.
    Removed,
}

/// Where one login went.
#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    /// The KV path in the `secret` mount, e.g. `logins/github.com/carter`.
    pub path: String,
    pub action: Action,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip)]
    pub secret_id: Option<Uuid>,
    #[serde(skip)]
    pub version: Option<i32>,
}

/// The outcome of an import or a sync. Holds no passwords.
#[derive(Debug, Default, Serialize)]
pub struct Report {
    /// Logins read from the source.
    pub total: usize,
    pub created: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub kept: usize,
    pub failed: usize,
    /// Logins in the source that were the same site and username as another one
    /// in the same source, and were merged into it.
    pub duplicates: usize,
    /// Logins a sync removed because they are gone from the source.
    pub removed: usize,
    /// Rows of the file that held no login, with the reason.
    pub skipped: Vec<Skipped>,
    pub entries: Vec<Entry>,
    /// True when nothing was written (a preview).
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Skipped {
    pub row: usize,
    pub reason: String,
}

impl Report {
    /// Add one login's outcome to the counts and the list.
    pub fn count(&mut self, e: Entry) {
        match e.action {
            Action::Created => self.created += 1,
            Action::Updated => self.updated += 1,
            Action::Unchanged => self.unchanged += 1,
            Action::Kept => self.kept += 1,
            Action::Failed => self.failed += 1,
            Action::Removed => self.removed += 1,
        }
        self.entries.push(e);
    }

    /// The counts alone, for an audit entry or a sync source's last result.
    pub fn summary(&self) -> Value {
        serde_json::json!({
            "total": self.total,
            "created": self.created,
            "updated": self.updated,
            "unchanged": self.unchanged,
            "kept": self.kept,
            "failed": self.failed,
            "duplicates": self.duplicates,
            "removed": self.removed,
            "skipped": self.skipped.len(),
        })
    }
}

/// Where logins are written.
pub struct Destination<'a> {
    pub store: &'a SecretStore,
    pub env: Uuid,
    /// Checked with [`super::check_folder`]; no leading or trailing slash.
    pub folder: &'a str,
    /// Recorded in each login's `source` field: `google`, `vaultwarden:<name>`...
    pub source: &'a str,
    pub actor: Option<Uuid>,
    pub on_existing: OnExisting,
    pub dry_run: bool,
}

impl Destination<'_> {
    /// The store's folder (`/logins/github.com/`) and name for a login.
    pub fn location(&self, login: &Login) -> (String, String) {
        (
            format!("/{}/{}/", self.folder, login.site()),
            login.entry_name(),
        )
    }
}

/// Merge logins that share a site and username, later values over earlier.
/// Returns the merged logins, each with the indexes of the inputs it holds.
pub fn dedupe(logins: Vec<Login>) -> (Vec<(Login, Vec<usize>)>, usize) {
    let mut by_key: BTreeMap<(String, String), (Login, Vec<usize>)> = BTreeMap::new();
    let mut duplicates = 0;
    for (i, l) in logins.into_iter().enumerate() {
        let key = (l.site(), l.entry_name());
        match by_key.get_mut(&key) {
            Some((have, idx)) => {
                duplicates += 1;
                merge_login(have, l);
                idx.push(i);
            }
            None => {
                by_key.insert(key, (l, vec![i]));
            }
        }
    }
    (by_key.into_values().collect(), duplicates)
}

fn merge_login(into: &mut Login, from: Login) {
    for (dst, src) in [
        (&mut into.title, from.title),
        (&mut into.url, from.url),
        (&mut into.username, from.username),
        (&mut into.password, from.password),
        (&mut into.notes, from.notes),
        (&mut into.totp, from.totp),
    ] {
        if !src.is_empty() {
            *dst = src;
        }
    }
}

/// Write many logins (merging duplicates first) and report what happened.
pub async fn write_all(dest: &Destination<'_>, logins: Vec<Login>) -> Report {
    let mut report = Report {
        total: logins.len(),
        dry_run: dest.dry_run,
        ..Default::default()
    };
    let (merged, duplicates) = dedupe(logins);
    report.duplicates = duplicates;
    for (login, _) in merged {
        report.count(write(dest, &login).await);
    }
    report
}

const FIELDS: [&str; 6] = ["title", "url", "username", "password", "notes", "totp"];

/// Write one login: create it, update it when it differs, or leave it.
pub async fn write(dest: &Destination<'_>, login: &Login) -> Entry {
    let (folder, name) = dest.location(login);
    let path = format!("{}{}", folder.trim_start_matches('/'), name);
    let fail = |e: String| Entry {
        path: path.clone(),
        action: Action::Failed,
        error: Some(e),
        secret_id: None,
        version: None,
    };

    let existing = match dest.store.get(dest.env, &folder, &name, None).await {
        // A soft-deleted latest version counts as no login.
        Ok(v) if v.version.deleted_at.is_some() || v.version.destroyed_at.is_some() => {
            Some((v.secret.id, v.version.version_num, Map::new(), false))
        }
        Ok(v) => {
            let map =
                serde_json::from_slice::<Map<String, Value>>(&v.plaintext).unwrap_or_default();
            Some((v.secret.id, v.version.version_num, map, true))
        }
        Err(e) if is_not_found(&e) => None,
        Err(e) => {
            tracing::error!("passwords: reading {path}: {e}");
            return fail("could not read the stored login".into());
        }
    };

    let mut map = existing
        .as_ref()
        .map(|(_, _, m, _)| m.clone())
        .unwrap_or_default();
    let before = map.clone();
    let values = [
        &login.title,
        &login.url,
        &login.username,
        &login.password,
        &login.notes,
        &login.totp,
    ];
    for (k, v) in FIELDS.iter().zip(values) {
        if v.is_empty() {
            continue;
        }
        // The title and URL only describe the login, and each manager words them
        // its own way (Google titles a login with its domain, and the site
        // already matched): fill them in, but do not overwrite them.
        let describes = matches!(*k, "title" | "url");
        let have = map
            .get(*k)
            .and_then(Value::as_str)
            .is_some_and(|x| !x.is_empty());
        if !(describes && have) {
            map.insert((*k).into(), Value::String(v.clone()));
        }
    }
    // Both always present, so a reader finds the fields it expects.
    for k in ["username", "password"] {
        map.entry(k).or_insert(Value::String(String::new()));
    }

    let action = match &existing {
        None => Action::Created,
        Some((_, _, _, false)) => Action::Created,
        Some((id, version, _, true)) => {
            let same = FIELDS.iter().all(|k| before.get(*k) == map.get(*k));
            if same || dest.on_existing == OnExisting::Keep {
                return Entry {
                    path,
                    action: if same {
                        Action::Unchanged
                    } else {
                        Action::Kept
                    },
                    error: None,
                    secret_id: Some(*id),
                    version: Some(*version),
                };
            }
            Action::Updated
        }
    };
    map.insert("source".into(), Value::String(dest.source.to_string()));

    if dest.dry_run {
        return Entry {
            path,
            action,
            error: None,
            secret_id: existing.map(|(id, ..)| id),
            version: None,
        };
    }
    let bytes = match serde_json::to_vec(&map) {
        Ok(b) => b,
        Err(e) => return fail(e.to_string()),
    };
    match dest
        .store
        .put(dest.env, &folder, &name, &bytes, "string", dest.actor)
        .await
    {
        Ok(v) => Entry {
            path,
            action,
            error: None,
            secret_id: Some(v.secret.id),
            version: Some(v.version.version_num),
        },
        Err(e) => {
            tracing::error!("passwords: writing {path}: {e}");
            fail("could not store the login".into())
        }
    }
}

fn is_not_found(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<crate::db::DbError>(),
        Some(crate::db::DbError::NotFound)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicates_merge_later_over_earlier() {
        let a = Login {
            url: "https://github.com".into(),
            username: "carter".into(),
            password: "old".into(),
            notes: "keep me".into(),
            ..Default::default()
        };
        let b = Login {
            url: "https://www.github.com/login".into(),
            username: "carter".into(),
            password: "new".into(),
            ..Default::default()
        };
        let c = Login {
            url: "https://github.com".into(),
            username: "other".into(),
            password: "x".into(),
            ..Default::default()
        };
        let (merged, dups) = dedupe(vec![a, b, c]);
        assert_eq!(dups, 1);
        assert_eq!(merged.len(), 2);
        let (l, idx) = &merged[0];
        assert_eq!(l.password, "new");
        assert_eq!(l.notes, "keep me");
        assert_eq!(idx, &vec![0, 1]);
    }
}
