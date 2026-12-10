//! Email + password auth provider. Disabled by default.
//! Enable with SECRETD_AUTH_EMAIL=true (or auth.email = true in config).
use super::provider::{
    AuthProvider, AuthUser, Credentials, ProviderField, ProviderInfo, ProviderKind,
};
use argon2::{
    password_hash::{PasswordHash, PasswordVerifier},
    Argon2,
};
use async_trait::async_trait;
use sqlx::Row;

pub struct EmailPasswordProvider;

/// Find the active account a typed email address signs in to, without regard to case.
///
/// An account whose stored address matches exactly is always picked, so every login
/// that worked before case-insensitive matching still reaches the same account.
/// Otherwise the address must match exactly one active account ignoring case: when
/// two accounts differ only in case (possible in databases made before migration
/// 0011 added a unique index on `lower(email)`), neither is picked, because guessing
/// could sign someone in to the wrong account.
///
/// Returns the row with `id`, `org_id`, `email`, `display_name`, `password_hash` and
/// `webauthn_credentials`.
pub async fn find_login_account(
    pool: &sqlx::PgPool,
    email: &str,
) -> Result<Option<sqlx::postgres::PgRow>, sqlx::Error> {
    let mut rows = sqlx::query(
        "SELECT id, org_id, email, display_name, password_hash, webauthn_credentials,
                (email = $1) AS exact
         FROM users
         WHERE lower(email) = lower($1) AND is_active = TRUE
         ORDER BY (email = $1) DESC
         LIMIT 2",
    )
    .bind(email)
    .fetch_all(pool)
    .await?;
    let exact = rows.first().is_some_and(|r| r.get::<bool, _>("exact"));
    if exact || rows.len() == 1 {
        return Ok(Some(rows.swap_remove(0)));
    }
    if rows.len() > 1 {
        tracing::warn!(
            "login refused: more than one account matches {email:?} ignoring case; \
             rename or deactivate the duplicates"
        );
    }
    Ok(None)
}

/// The key a login throttle counts attempts under for this address: every spelling
/// that reaches the same account shares one budget.
pub fn throttle_key(email: &str) -> String {
    email.trim().to_lowercase()
}

/// A well-formed Argon2 hash that no password matches, verified against when there
/// is no real one to check (see `authenticate`).
fn decoy_hash() -> PasswordHash<'static> {
    static DECOY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let hash = DECOY.get_or_init(|| {
        super::apikey::ApiKeyService::hash(&uuid::Uuid::new_v4().to_string())
            .expect("hashing a decoy password")
    });
    PasswordHash::new(hash).expect("a hash we just made parses")
}

#[async_trait]
impl AuthProvider for EmailPasswordProvider {
    fn id(&self) -> &str {
        "email"
    }

    fn info(&self) -> ProviderInfo {
        ProviderInfo {
            id: "email".into(),
            display_name: "Email & Password".into(),
            kind: ProviderKind::Form {
                fields: vec![
                    ProviderField {
                        name: "email".into(),
                        label: "Email".into(),
                        kind: "text".into(),
                        required: true,
                    },
                    ProviderField {
                        name: "password".into(),
                        label: "Password".into(),
                        kind: "password".into(),
                        required: true,
                    },
                ],
            },
        }
    }

    async fn authenticate(
        &self,
        creds: &Credentials,
        pool: &sqlx::PgPool,
    ) -> anyhow::Result<AuthUser> {
        let email = creds["email"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("email required"))?;
        let password = creds["password"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("password required"))?;

        let row = find_login_account(pool, email).await?;

        // An unknown address, or an account with no password (one that signs in
        // through OpenID Connect), must look like a wrong password: same answer, and
        // the same hashing work, so neither the reply nor its timing says which
        // accounts exist.
        let hash: Option<String> = match &row {
            Some(r) => r.try_get("password_hash")?,
            None => None,
        };
        let (Some(row), Some(hash)) = (row, hash) else {
            let _ = Argon2::default().verify_password(password.as_bytes(), &decoy_hash());
            return Err(anyhow::anyhow!("invalid credentials"));
        };

        let parsed =
            PasswordHash::new(&hash).map_err(|_| anyhow::anyhow!("invalid credentials"))?;
        let ok = Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok();
        if !ok {
            return Err(anyhow::anyhow!("invalid credentials"));
        }

        Ok(AuthUser {
            user_id: Some(row.get("id")),
            org_id: row.get("org_id"),
            email: row.get("email"),
            display_name: row.try_get("display_name").ok().flatten(),
            roles: vec![],
        })
    }
}

/// Check at startup that no two accounts' addresses differ only in case, and make the
/// `lower(email)` index unique once that holds.
///
/// Migration 0011 leaves the index non-unique when such pairs already exist (see the
/// migration). They are left for an administrator to resolve, with a warning at every
/// start; when none remain, the index is rebuilt as unique. Servers starting together
/// take turns behind an advisory lock, and a pair created while the index is rebuilt
/// makes the rebuild fail and roll back, leaving the old index in place.
pub async fn enforce_unique_emails(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('secretd:unique-emails'))")
        .execute(&mut *tx)
        .await?;
    let unique: Option<bool> = sqlx::query_scalar(
        "SELECT i.indisunique FROM pg_index i
         JOIN pg_class c ON c.oid = i.indexrelid
         WHERE c.relname = 'idx_users_email_lower'
           AND c.relnamespace = to_regnamespace(current_schema())",
    )
    .fetch_optional(&mut *tx)
    .await?;
    if unique != Some(false) {
        return Ok(());
    }
    let groups: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM (
             SELECT 1 FROM users GROUP BY lower(email) HAVING COUNT(*) > 1
         ) d",
    )
    .fetch_one(&mut *tx)
    .await?;
    if groups > 0 {
        tracing::warn!(
            "{groups} email address(es) belong to more than one account when case is \
             ignored; a login that matches one of them exactly still works, any other \
             spelling is refused. Find them with: SELECT lower(email), array_agg(email) \
             FROM users GROUP BY 1 HAVING COUNT(*) > 1; then rename or deactivate the \
             extra accounts"
        );
        return Ok(());
    }
    sqlx::query("DROP INDEX idx_users_email_lower")
        .execute(&mut *tx)
        .await?;
    sqlx::query("CREATE UNIQUE INDEX idx_users_email_lower ON users (lower(email))")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!("email addresses are now unique without regard to case");
    Ok(())
}
