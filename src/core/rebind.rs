//! Upgrade pass: re-encrypt values stored before ciphertext was bound to its
//! record (`aad_version` 0) so that they are bound (`aad_version` 1).
//!
//! It runs at startup, after the schema migrations, and is safe to interrupt and
//! to run again, including from several instances at once:
//!
//! - Rows are converted in batches, one transaction per batch. A version row,
//!   its new DEK row and the removal of its old DEK row commit together, so every
//!   row is always readable in exactly one format, the one its `aad_version` says.
//! - Each new ciphertext is decrypted and compared with the original plaintext
//!   before it is written; a mismatch aborts the batch and changes nothing.
//! - Only rows still at `aad_version` 0 are selected, and they are locked
//!   (`FOR UPDATE SKIP LOCKED` on Postgres), so a second run, or a concurrent one,
//!   skips work already done or in progress.
//! - A row that does not decrypt (wrong KEK, damaged data) is left as it was and
//!   counted, never dropped; the pass moves past it.
//!
//! It does not run under [`LegacyPolicy::Reject`]: there it would bind whatever is
//! in a legacy row, including a value moved there, to that row.

use anyhow::{bail, Context, Result};
use sqlx::{PgPool, Row, SqlitePool};
use uuid::Uuid;

use crate::auth::totp::SEED_SEAL_KIND;
use crate::core::crypto::{seal_context, CryptoEngine, LegacyPolicy};
use crate::db::{SecretBinding, StoredValue, AAD_LEGACY, AAD_V1};

/// Rows converted per transaction.
const BATCH: i64 = 200;

/// What one pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RebindReport {
    /// Secret versions re-encrypted bound.
    pub versions: u64,
    /// TOTP seeds re-sealed bound.
    pub totp_seeds: u64,
    /// Legacy rows that did not decrypt and were left unchanged.
    pub failed: u64,
}

/// Run the pass on Postgres (secret versions and TOTP seeds), or under
/// [`LegacyPolicy::Reject`] only count what is left.
pub async fn run_postgres(pool: &PgPool, crypto: &CryptoEngine) -> Result<RebindReport> {
    if crypto.legacy_policy() == LegacyPolicy::Reject {
        let left: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM secret_versions
                     WHERE aad_version = 0 AND destroyed_at IS NULL)
                  + (SELECT COUNT(*) FROM users
                     WHERE totp_secret_aad_version = 0 AND totp_secret_encrypted IS NOT NULL)",
        )
        .fetch_one(pool)
        .await?;
        if left > 0 {
            tracing::error!(
                "{left} stored values are in the unbound legacy format and cannot be read under \
                 SECRETD_LEGACY_CIPHERTEXT=reject; start once with it unset to re-encrypt them"
            );
        }
        return Ok(RebindReport::default());
    }
    let mut report = RebindReport::default();
    rebind_pg_versions(pool, crypto, &mut report).await?;
    rebind_pg_totp(pool, crypto, &mut report).await?;
    log(&report);
    Ok(report)
}

/// Run the pass on SQLite (secret versions; SQLite mode has no native users).
pub async fn run_sqlite(pool: &SqlitePool, crypto: &CryptoEngine) -> Result<RebindReport> {
    if crypto.legacy_policy() == LegacyPolicy::Reject {
        let left: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM secret_versions WHERE aad_version = 0 AND destroyed_at IS NULL",
        )
        .fetch_one(pool)
        .await?;
        if left > 0 {
            tracing::error!(
                "{left} secret versions are in the unbound legacy format and cannot be read under \
                 SECRETD_LEGACY_CIPHERTEXT=reject; start once with it unset to re-encrypt them"
            );
        }
        return Ok(RebindReport::default());
    }
    let mut report = RebindReport::default();
    rebind_sqlite_versions(pool, crypto, &mut report).await?;
    log(&report);
    Ok(report)
}

fn log(r: &RebindReport) {
    if r.versions > 0 || r.totp_seeds > 0 {
        tracing::info!(
            versions = r.versions,
            totp_seeds = r.totp_seeds,
            "re-encrypted legacy values bound to their records"
        );
    }
    if r.failed > 0 {
        tracing::error!(
            failed = r.failed,
            "legacy values that did not decrypt were left unchanged; check SECRETD_KEK"
        );
    }
}

/// Decrypt a legacy value and encrypt it again bound to `binding`, checking that
/// the result reads back as the same plaintext.
fn reencrypt(
    crypto: &CryptoEngine,
    ciphertext: &[u8],
    nonce: &[u8],
    encrypted_dek: &[u8],
    binding: &SecretBinding,
) -> Result<Option<crate::db::EncryptResult>> {
    let Ok(plaintext) = crypto.decrypt_legacy(ciphertext, nonce, encrypted_dek) else {
        return Ok(None);
    };
    let enc = crypto.encrypt(&plaintext, binding)?;
    let back = crypto.decrypt(
        &StoredValue {
            ciphertext: &enc.ciphertext,
            nonce: &enc.nonce,
            encrypted_dek: &enc.encrypted_dek,
            dek_id: enc.dek_id,
            aad_version: enc.aad_version,
        },
        binding,
    )?;
    if back != plaintext {
        bail!(
            "re-encrypted value of secret {} did not read back",
            binding.secret_id
        );
    }
    Ok(Some(enc))
}

async fn rebind_pg_versions(
    pool: &PgPool,
    crypto: &CryptoEngine,
    report: &mut RebindReport,
) -> Result<()> {
    // Keyset pagination: rows that fail to decrypt stay at aad_version 0, and must
    // not be selected again in this pass.
    let mut after = Uuid::nil();
    loop {
        let mut tx = pool.begin().await?;
        let rows = sqlx::query(
            "SELECT sv.id, sv.secret_id, sv.version_num, sv.dek_id, sv.encrypted_value, sv.nonce,
                    s.environment_id, s.path, s.name, dk.encrypted_dek, dk.kek_version_id
             FROM secret_versions sv
             JOIN secrets s ON s.id = sv.secret_id
             JOIN data_encryption_keys dk ON dk.id = sv.dek_id
             WHERE sv.aad_version = $1 AND sv.destroyed_at IS NULL AND sv.id > $2
             ORDER BY sv.id
             LIMIT $3
             FOR UPDATE OF sv SKIP LOCKED",
        )
        .bind(AAD_LEGACY)
        .bind(after)
        .bind(BATCH)
        .fetch_all(&mut *tx)
        .await
        .context("select legacy secret versions")?;
        let Some(last) = rows.last() else {
            break;
        };
        after = last.get("id");

        for row in &rows {
            let version_id: Uuid = row.get("id");
            let old_dek: Uuid = row.get("dek_id");
            let binding = SecretBinding {
                environment_id: row.get("environment_id"),
                path: row.get("path"),
                name: row.get("name"),
                secret_id: row.get("secret_id"),
                version_num: row.get("version_num"),
            };
            let Some(enc) = reencrypt(
                crypto,
                row.get::<&[u8], _>("encrypted_value"),
                row.get::<&[u8], _>("nonce"),
                row.get::<&[u8], _>("encrypted_dek"),
                &binding,
            )?
            else {
                tracing::error!(%version_id, "legacy secret version does not decrypt; left unchanged");
                report.failed += 1;
                continue;
            };

            // A fresh DEK row rather than rewrapping the old one in place: a legacy
            // DEK row could be shared, and its other users must keep reading it.
            sqlx::query(
                "INSERT INTO kek_versions (id, provider) VALUES ($1, 'local')
                 ON CONFLICT (id) DO NOTHING",
            )
            .bind(enc.kek_version_id)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO data_encryption_keys (id, kek_version_id, encrypted_dek)
                 VALUES ($1, $2, $3)",
            )
            .bind(enc.dek_id)
            .bind(enc.kek_version_id)
            .bind(&enc.encrypted_dek)
            .execute(&mut *tx)
            .await?;
            let n = sqlx::query(
                "UPDATE secret_versions
                 SET dek_id = $2, encrypted_value = $3, nonce = $4, aad_version = $5
                 WHERE id = $1 AND aad_version = $6",
            )
            .bind(version_id)
            .bind(enc.dek_id)
            .bind(&enc.ciphertext)
            .bind(&enc.nonce)
            .bind(AAD_V1)
            .bind(AAD_LEGACY)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if n != 1 {
                bail!("secret version {version_id} changed during re-encryption");
            }
            sqlx::query(
                "DELETE FROM data_encryption_keys d WHERE d.id = $1
                   AND NOT EXISTS (SELECT 1 FROM secret_versions WHERE dek_id = d.id)
                   AND NOT EXISTS (SELECT 1 FROM sync_configs WHERE credentials_dek_id = d.id)",
            )
            .bind(old_dek)
            .execute(&mut *tx)
            .await?;
            report.versions += 1;
        }
        tx.commit().await.context("commit re-encrypted batch")?;
    }
    Ok(())
}

async fn rebind_pg_totp(
    pool: &PgPool,
    crypto: &CryptoEngine,
    report: &mut RebindReport,
) -> Result<()> {
    let mut after = Uuid::nil();
    loop {
        let mut tx = pool.begin().await?;
        let rows = sqlx::query(
            "SELECT id, totp_secret_encrypted FROM users
             WHERE totp_secret_aad_version = $1 AND totp_secret_encrypted IS NOT NULL AND id > $2
             ORDER BY id LIMIT $3
             FOR UPDATE SKIP LOCKED",
        )
        .bind(AAD_LEGACY)
        .bind(after)
        .bind(BATCH)
        .fetch_all(&mut *tx)
        .await
        .context("select legacy TOTP seeds")?;
        let Some(last) = rows.last() else {
            break;
        };
        after = last.get("id");

        for row in &rows {
            let user_id: Uuid = row.get("id");
            let Ok(seed) = crypto.open(row.get::<&[u8], _>("totp_secret_encrypted")) else {
                tracing::error!(%user_id, "legacy TOTP seed does not open; left unchanged");
                report.failed += 1;
                continue;
            };
            let context = seal_context(SEED_SEAL_KIND, user_id);
            let sealed = crypto.seal_bound(&seed, &context)?;
            if crypto.open_bound(&sealed, &context)? != seed {
                bail!("re-sealed TOTP seed of user {user_id} did not read back");
            }
            sqlx::query(
                "UPDATE users SET totp_secret_encrypted = $2, totp_secret_aad_version = $3
                 WHERE id = $1 AND totp_secret_aad_version = $4",
            )
            .bind(user_id)
            .bind(&sealed)
            .bind(AAD_V1)
            .bind(AAD_LEGACY)
            .execute(&mut *tx)
            .await?;
            report.totp_seeds += 1;
        }
        tx.commit().await.context("commit re-sealed batch")?;
    }
    Ok(())
}

async fn rebind_sqlite_versions(
    pool: &SqlitePool,
    crypto: &CryptoEngine,
    report: &mut RebindReport,
) -> Result<()> {
    let parse = |s: String| Uuid::parse_str(&s).context("stored id is not a UUID");
    let mut after = String::new();
    loop {
        // SQLite has one writer at a time; the transaction makes each batch atomic.
        let mut tx = pool.begin().await?;
        let rows = sqlx::query(
            "SELECT sv.id, sv.secret_id, sv.version_num, sv.dek_id, sv.encrypted_value, sv.nonce,
                    s.environment_id, s.path, s.name, dk.encrypted_dek, dk.kek_version_id
             FROM secret_versions sv
             JOIN secrets s ON s.id = sv.secret_id
             JOIN data_encryption_keys dk ON dk.id = sv.dek_id
             WHERE sv.aad_version = ? AND sv.destroyed_at IS NULL AND sv.id > ?
             ORDER BY sv.id
             LIMIT ?",
        )
        .bind(AAD_LEGACY)
        .bind(&after)
        .bind(BATCH)
        .fetch_all(&mut *tx)
        .await
        .context("select legacy secret versions")?;
        let Some(last) = rows.last() else {
            break;
        };
        after = last.get("id");

        for row in &rows {
            let version_id: String = row.get("id");
            let old_dek: String = row.get("dek_id");
            let binding = SecretBinding {
                environment_id: parse(row.get("environment_id"))?,
                path: row.get("path"),
                name: row.get("name"),
                secret_id: parse(row.get("secret_id"))?,
                version_num: row.get("version_num"),
            };
            let Some(enc) = reencrypt(
                crypto,
                row.get::<&[u8], _>("encrypted_value"),
                row.get::<&[u8], _>("nonce"),
                row.get::<&[u8], _>("encrypted_dek"),
                &binding,
            )?
            else {
                tracing::error!(%version_id, "legacy secret version does not decrypt; left unchanged");
                report.failed += 1;
                continue;
            };
            // SQLite mode records every DEK under one fixed KEK row; keep it.
            let kek_row: String = row.get("kek_version_id");
            sqlx::query(
                "INSERT INTO data_encryption_keys (id, kek_version_id, encrypted_dek) VALUES (?, ?, ?)",
            )
            .bind(enc.dek_id.to_string())
            .bind(&kek_row)
            .bind(&enc.encrypted_dek)
            .execute(&mut *tx)
            .await?;
            let n = sqlx::query(
                "UPDATE secret_versions
                 SET dek_id = ?, encrypted_value = ?, nonce = ?, aad_version = ?
                 WHERE id = ? AND aad_version = ?",
            )
            .bind(enc.dek_id.to_string())
            .bind(&enc.ciphertext)
            .bind(&enc.nonce)
            .bind(AAD_V1)
            .bind(&version_id)
            .bind(AAD_LEGACY)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if n != 1 {
                bail!("secret version {version_id} changed during re-encryption");
            }
            sqlx::query(
                "DELETE FROM data_encryption_keys WHERE id = ?1
                   AND NOT EXISTS (SELECT 1 FROM secret_versions WHERE dek_id = ?1)
                   AND NOT EXISTS (SELECT 1 FROM sync_configs WHERE credentials_dek_id = ?1)",
            )
            .bind(&old_dek)
            .execute(&mut *tx)
            .await?;
            report.versions += 1;
        }
        tx.commit().await.context("commit re-encrypted batch")?;
    }
    Ok(())
}
