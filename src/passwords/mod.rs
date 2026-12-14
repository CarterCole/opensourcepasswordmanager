//! Website passwords brought in from other password managers.
//!
//! Two ways in:
//! - **Import** of an export file: Google Password Manager and Chrome CSV, Apple
//!   Passwords and Safari CSV, Bitwarden/Vaultwarden CSV or unencrypted JSON, and
//!   the FIDO Credential Exchange Format (CXF) JSON. Google and Apple offer no API
//!   for their password stores, so an export file is the only way to read them;
//!   importing the same file again updates what changed and leaves the rest.
//! - **Sync** from a Vaultwarden (or Bitwarden) account, which does have an API:
//!   [`bitwarden`] signs in, decrypts the vault with the master password and
//!   [`store`] writes each login, on a schedule.
//!
//! Every login lands in the KV store as one secret, at
//! `<folder>/<site>/<username>` in the `secret` mount (folder `logins` by
//! default), holding a JSON map of `title`, `url`, `username`, `password`,
//! `notes`, `totp` and `source`. Two logins for the same site and username are the
//! same secret, whichever manager they came from, so importing from several does
//! not make duplicates.
pub mod bitwarden;
pub mod formats;
pub mod store;

use serde::Serialize;

/// One website login, as read from another password manager.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Login {
    pub title: String,
    pub url: String,
    pub username: String,
    pub password: String,
    pub notes: String,
    /// A TOTP seed or `otpauth://` URI, as the source gave it.
    pub totp: String,
}

impl Login {
    fn trimmed(mut self) -> Self {
        for f in [
            &mut self.title,
            &mut self.url,
            &mut self.username,
            &mut self.totp,
        ] {
            *f = f.trim().to_string();
        }
        self
    }

    /// Nothing worth keeping: no password, no username and no TOTP seed.
    pub fn is_empty(&self) -> bool {
        self.password.is_empty() && self.username.is_empty() && self.totp.is_empty()
    }

    /// The site this login is for: the URL's host without `www.`, an Android
    /// app's package name, or failing those the title.
    pub fn site(&self) -> String {
        if let Some(host) = host_of(&self.url) {
            return segment(&host);
        }
        if !self.title.is_empty() {
            // A title is often the site already ("github.com"); keep it readable.
            return segment(&self.title.to_lowercase());
        }
        "untitled".into()
    }

    /// The secret's name: the username, or `_` when there is none.
    pub fn entry_name(&self) -> String {
        if self.username.is_empty() {
            "_".into()
        } else {
            segment(&self.username)
        }
    }
}

fn host_of(url: &str) -> Option<String> {
    let url = url.trim();
    if url.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(url)
        .ok()
        .filter(|u| u.host_str().is_some())
        .or_else(|| url::Url::parse(&format!("https://{url}")).ok())?;
    let host = parsed.host_str()?.trim_end_matches('.').to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    (!host.is_empty()).then_some(host)
}

/// A string made safe for one path segment: letters, digits and `. _ - @ +` kept,
/// anything else (a slash, a space) replaced by `_`, at most 128 characters, and
/// never `.`/`..` or empty.
pub fn segment(s: &str) -> String {
    let mut out: String = s
        .trim()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '+') {
                c
            } else {
                '_'
            }
        })
        .take(128)
        .collect();
    if out.chars().all(|c| c == '.') {
        out = out.replace('.', "_");
    }
    if out.is_empty() {
        "_".into()
    } else {
        out
    }
}

/// Check a folder given by a person (`logins`, `personal/web`): one or more
/// segments of letters, digits, `.`, `_` and `-`, no `.`/`..`. Returns it without
/// leading or trailing slashes.
pub fn check_folder(folder: &str) -> Result<String, String> {
    let folder = folder.trim().trim_matches('/');
    if folder.is_empty() {
        return Err("folder must not be empty".into());
    }
    if folder.len() > 200 {
        return Err("folder is too long".into());
    }
    for part in folder.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(format!(
                "folder {folder:?} has an empty or relative segment"
            ));
        }
        if !part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(format!(
                "folder {folder:?}: use only letters, digits, '.', '_', '-' and '/'"
            ));
        }
    }
    Ok(folder.to_string())
}

/// The default folder for imported and synced logins.
pub const DEFAULT_FOLDER: &str = "logins";

#[cfg(test)]
mod tests {
    use super::*;

    fn login(url: &str, title: &str, user: &str) -> Login {
        Login {
            url: url.into(),
            title: title.into(),
            username: user.into(),
            password: "pw".into(),
            ..Default::default()
        }
    }

    #[test]
    fn site_comes_from_the_url_host() {
        assert_eq!(
            login("https://www.GitHub.com/login", "", "").site(),
            "github.com"
        );
        assert_eq!(
            login("accounts.google.com", "", "").site(),
            "accounts.google.com"
        );
        assert_eq!(
            login("android://abc123==@com.twitter.android/", "", "").site(),
            "com.twitter.android"
        );
        assert_eq!(login("", "My Bank", "").site(), "my_bank");
        assert_eq!(login("", "", "").site(), "untitled");
    }

    #[test]
    fn names_are_one_safe_segment() {
        assert_eq!(
            login("", "", "carter@example.com").entry_name(),
            "carter@example.com"
        );
        assert_eq!(login("", "", "a/b c").entry_name(), "a_b_c");
        assert_eq!(login("", "", "").entry_name(), "_");
        assert_eq!(segment(".."), "__");
    }

    #[test]
    fn folders_are_checked() {
        assert_eq!(check_folder("/logins/").unwrap(), "logins");
        assert_eq!(check_folder("personal/web").unwrap(), "personal/web");
        assert!(check_folder("a/../b").is_err());
        assert!(check_folder("a b").is_err());
        assert!(check_folder("").is_err());
    }
}
